# Vulnerability Scan Report — `contact-form-7-paypal-add-on` v2.5

- Generated: 2026-07-29 06:14:59Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `41726f8134200ec89b3709d182e5b116b085792709ed31251710174157042412`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🔵 inconclusive_authgated | 6 |
| ⚪ needs_review | 3 |
| ⚫ likely_false_positive | 11 |

## Findings (candidates / confirmed)

### 🟡 SSRF — `includes/ppcp_frontend.php:78` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/ppcp_frontend.php
+++ b/includes/ppcp_frontend.php
@@ -78 +78 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post(
```

### 🔵 XSS — `includes/admin/settings_page.php:152` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/admin/settings_page.php
+++ b/includes/admin/settings_page.php
@@ -152 +152 @@
+	// FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
 	<div id="1" style="display:none;border: 1px solid #CCCCCC;<?php echo $active_tab == '1' ? 'display:block;' : ''; ?>">
```

### 🔵 XSS — `includes/admin/settings_page.php:198` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/admin/settings_page.php
+++ b/includes/admin/settings_page.php
@@ -198 +198 @@
+	// FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
 	<div id="3" style="display:none;border: 1px solid #CCCCCC;<?php echo $active_tab == '3' ? 'display:block;' : ''; ?>">
```

### 🔵 XSS — `includes/admin/settings_page.php:275` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/admin/settings_page.php
+++ b/includes/admin/settings_page.php
@@ -275 +275 @@
+	// FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
 	<div id="4" style="display:none;border: 1px solid #CCCCCC;<?php echo $active_tab == '4' ? 'display:block;' : ''; ?>">
```

### 🔵 XSS — `includes/admin/settings_page.php:327` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/admin/settings_page.php
+++ b/includes/admin/settings_page.php
@@ -327 +327 @@
+	// FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
 	<div id="5" style="display:none;border: 1px solid #CCCCCC;<?php echo $active_tab == '5' ? 'display:block;' : ''; ?>">
```

### 🔵 XSS — `includes/admin/settings_page.php:370` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/admin/settings_page.php
+++ b/includes/admin/settings_page.php
@@ -370 +370 @@
+	// FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
 	<div id="6" style="display:none;border: 1px solid #CCCCCC;<?php echo $active_tab == '6' ? 'display:block;' : ''; ?>">
```

### 🔵 XSS — `includes/admin/settings_page.php:436` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/admin/settings_page.php
+++ b/includes/admin/settings_page.php
@@ -436 +436 @@
+	// FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
 	<div id="7" style="display:none;border: 1px solid #CCCCCC;<?php echo $active_tab == '7' ? 'display:block;' : ''; ?>">
```

### ⚪ HEADER_INJECTION — `includes/redirect_methods.php:221` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/redirect_methods.php
+++ b/includes/redirect_methods.php
@@ -221 +221 @@
+			// FIX: strip CR/LF and sanitize before header( $gateway )
 			setcookie('cf7pp_gateway', 				$gateway, time()+3600, COOKIEPATH, COOKIE_DOMAIN, is_ssl(), true);
```

### ⚪ HEADER_INJECTION — `includes/redirect_methods.php:222` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/redirect_methods.php
+++ b/includes/redirect_methods.php
@@ -222 +222 @@
+			// FIX: strip CR/LF and sanitize before header( $amount_total )
 			setcookie('cf7pp_amount_total', 		$amount_total, time()+3600, COOKIEPATH, COOKIE_DOMAIN, is_ssl(), true);
```

### ⚪ HEADER_INJECTION — `includes/redirect_methods.php:224` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/redirect_methods.php
+++ b/includes/redirect_methods.php
@@ -224 +224 @@
+			// FIX: strip CR/LF and sanitize before header( $stripe_email )
 			setcookie('cf7pp_stripe_email', 		$stripe_email, time()+3600, COOKIEPATH, COOKIE_DOMAIN, is_ssl(), true);
```

## Cross-verified false positives

### ⚫ LFI — `includes/payments/paypal_handler.php:79` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/payments/paypal_handler.php
+++ b/includes/payments/paypal_handler.php
@@ -79 +79 @@
+	// FIX: use an allowlist; validate_file($payload) and restrict to a known base dir
 	$payload = file_get_contents('php://input');
```

### ⚫ LFI — `includes/payments/stripe_handler.php:163` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/payments/stripe_handler.php
+++ b/includes/payments/stripe_handler.php
@@ -163 +163 @@
+    // FIX: use an allowlist; validate_file($payload) and restrict to a known base dir
     $payload = @file_get_contents('php://input');
```

### ⚫ XSS — `includes/admin/settings_page.php:82` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/settings_page.php
+++ b/includes/admin/settings_page.php
@@ -82 +82 @@
+				// FIX: esc_html( $_POST['hidden_tab_value'] )   /* or esc_attr / wp_kses_post depending on context */
 				window.location.replace("?page=cf7pp_admin_table&tab=<?php echo isset($_POST['hidden_tab_value']) ? (int)$_POST['hidden_tab_value'] : (int) $active_tab; ?>&saved=1");
```

### ⚫ XSS — `includes/admin/settings_page.php:130` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/settings_page.php
+++ b/includes/admin/settings_page.php
@@ -130 +130 @@
+			// FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
 			<a onclick='closetabs("1,3,4,5,6,7");newtab("1");' href="#" id="id1" class="nav-tab <?php echo $active_tab == '1' ? 'nav-tab-active' : ''; ?>"><?php esc_html_e('Getting Started', 'contact-form-7-paypal-add-on'); ?></a>
```

### ⚫ XSS — `includes/admin/settings_page.php:131` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/settings_page.php
+++ b/includes/admin/settings_page.php
@@ -131 +131 @@
+			// FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
 			<a onclick='closetabs("1,3,4,5,6,7");newtab("3");' href="#" id="id3" class="nav-tab <?php echo $active_tab == '3' ? 'nav-tab-active' : ''; ?>"><?php esc_html_e('Language & Currency', 'contact-form-7-paypal-add-on'); ?></a>
```

### ⚫ XSS — `includes/admin/settings_page.php:132` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/settings_page.php
+++ b/includes/admin/settings_page.php
@@ -132 +132 @@
+			// FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
 			<a onclick='closetabs("1,3,4,5,6,7");newtab("4");' href="#" id="id4" class="nav-tab <?php echo $active_tab == '4' ? 'nav-tab-active' : ''; ?>"><?php esc_html_e('PayPal', 'contact-form-7-paypal-add-on'); ?></a>
```

### ⚫ XSS — `includes/admin/settings_page.php:133` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/settings_page.php
+++ b/includes/admin/settings_page.php
@@ -133 +133 @@
+			// FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
 			<a onclick='closetabs("1,3,4,5,6,7");newtab("5");' href="#" id="id5" class="nav-tab <?php echo $active_tab == '5' ? 'nav-tab-active' : ''; ?>"><?php esc_html_e('Stripe', 'contact-form-7-paypal-add-on'); ?></a>
```

### ⚫ XSS — `includes/admin/settings_page.php:134` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/settings_page.php
+++ b/includes/admin/settings_page.php
@@ -134 +134 @@
+			// FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
 			<a onclick='closetabs("1,3,4,5,6,7");newtab("6");' href="#" id="id6" class="nav-tab <?php echo $active_tab == '6' ? 'nav-tab-active' : ''; ?>"><?php esc_html_e('Other', 'contact-form-7-paypal-add-on'); ?></a>
```

### ⚫ XSS — `includes/admin/settings_page.php:135` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/settings_page.php
+++ b/includes/admin/settings_page.php
@@ -135 +135 @@
+			// FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
 			<a onclick='closetabs("1,3,4,5,6,7");newtab("7");' href="#" id="id7" class="nav-tab <?php echo $active_tab == '7' ? 'nav-tab-active' : ''; ?>"><?php esc_html_e('Extensions', 'contact-form-7-paypal-add-on'); ?></a>
```

### ⚫ XSS — `includes/admin/settings_page.php:457` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/settings_page.php
+++ b/includes/admin/settings_page.php
@@ -457 +457 @@
+	// FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
 	<input type='hidden' name='hidden_tab_value' id="hidden_tab_value" value="<?php echo (int) $active_tab; ?>">
```

### ⚫ XSS — `includes/payments/cpt.php:358` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/payments/cpt.php
+++ b/includes/payments/cpt.php
@@ -358 +358 @@
+			// FIX: esc_html( $status )   /* or esc_attr / wp_kses_post depending on context */
 			echo esc_html( cf7pp_get_payment_status_label($status) );
```

---

```
======================================
Round Summary

Target:          contact-form-7-paypal-add-on
Version:         2.5
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      10  FalsePositives(x-verified): 11
Root Cause:      $response = wp_remote_post(
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
