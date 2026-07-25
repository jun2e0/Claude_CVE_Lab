# Vulnerability Scan Report — `sms-alert` v3.9.7

- Generated: 2026-07-25 01:42:50Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `90392a556f15a2fef3ae31147ab5e983e3c4755f5349b05f507aa2a132d82f2a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 4 |
| ⚫ likely_false_positive | 11 |

## Findings (candidates / confirmed)

### 🔵 XSS — `template/sms_campaign.php:194` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/template/sms_campaign.php
+++ b/template/sms_campaign.php
@@ -194 +194 @@
+                      // FIX: esc_html( $_SERVER['HTTP_REFERER'] )   /* or esc_attr / wp_kses_post depending on context */
                       <a href="<?php echo $_SERVER['HTTP_REFERER']; ?>" style="margin-top:20px; margin-left:10px;"> Go Back</a>
```

### 🟣 BROKEN_ACCESS_CONTROL — `helper/feedback.php:57` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:skip_onboarding_popup`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler skipOnboardingPopup() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `helper/feedback.php:56` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:skip_onboarding_popup`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax skipOnboardingPopup() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `helper/share-cart.php:59` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:save_cart_data`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler saveShareCartData() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['smsalert_wp_sharecart_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `helper/share-cart.php:58` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:save_cart_data`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax saveShareCartData() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SQLI — `helper/wc-integration.php:1737` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/helper/wc-integration.php
+++ b/helper/wc-integration.php
@@ -1737 +1737 @@
+            // FIX: $wpdb->prepare( "... WHERE col = %s", $total_items )   /* never interpolate raw */
             $total_items = $wpdb->get_var("SELECT COUNT(id) FROM $table_name WHERE source='".$source."'");// will be used in pagination settings
```

### ⚫ XSS — `handler/forms/class-learnpressregistration.php:158` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/handler/forms/class-learnpressregistration.php
+++ b/handler/forms/class-learnpressregistration.php
@@ -158 +158 @@
+                // FIX: esc_html( $_POST['billing_phone'] )   /* or esc_attr / wp_kses_post depending on context */
                 <input id ="billing_phone" name="billing_phone" type="text" placeholder="<?php esc_attr_e('Phone', 'sms-alert'); ?>" autocomplete="phone" value="<?php echo esc_attr(LP_Helper::sanitize_params_submitted($_POST['billing_phone'] ?? '')); ?>">
```

### ⚫ XSS — `handler/forms/woocommerce/wc-checkout.php:2812` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/handler/forms/woocommerce/wc-checkout.php
+++ b/handler/forms/woocommerce/wc-checkout.php
@@ -2812 +2812 @@
+        // FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
         <input type="hidden" name="page" value="<?php echo empty($_REQUEST['page']) ? '' : esc_attr($_REQUEST['page']); ?>"/>
```

### ⚫ XSS — `helper/class-abandonedcart.php:543` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/helper/class-abandonedcart.php
+++ b/helper/class-abandonedcart.php
@@ -543 +543 @@
+                    // FIX: esc_html( $deleted_row_count )   /* or esc_attr / wp_kses_post depending on context */
                     <div class="updated below-h2" id="message"><p>Items deleted:  <?php echo esc_attr($deleted_row_count); ?></p></div>
```

### ⚫ XSS — `helper/class-abandonedcart.php:553` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/helper/class-abandonedcart.php
+++ b/helper/class-abandonedcart.php
@@ -553 +553 @@
+                    // FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
                     <input type="hidden" name="page" value="<?php echo esc_attr($_REQUEST['page']); ?>"/>
```

### ⚫ XSS — `helper/class-abandonedcart.php:859` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/helper/class-abandonedcart.php
+++ b/helper/class-abandonedcart.php
@@ -859 +859 @@
+                    // FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
                     <input type="hidden" name="page" value="<?php echo esc_attr($_REQUEST['page']); ?>"/>
```

### ⚫ XSS — `helper/class-abandonedcart.php:879` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/helper/class-abandonedcart.php
+++ b/helper/class-abandonedcart.php
@@ -879 +879 @@
+                    // FIX: esc_html( $start_end_date_div_show )   /* or esc_attr / wp_kses_post depending on context */
                     <div class = "sa_start_end_date_div" id = "sa_start_end_date_div" style="display: <?php echo esc_attr($start_end_date_div_show); ?>"  >
```

### ⚫ XSS — `helper/class-backinstock.php:1139` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/helper/class-backinstock.php
+++ b/helper/class-backinstock.php
@@ -1139 +1139 @@
+        // FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
         <input type="hidden" name="page" value="<?php echo esc_attr(empty($_REQUEST['page']) ? '' : $_REQUEST['page']); ?>"/>
```

### ⚫ XSS — `helper/wc-integration.php:1492` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/helper/wc-integration.php
+++ b/helper/wc-integration.php
@@ -1492 +1492 @@
+                                        // FIX: esc_html( $deleted_row_count )   /* or esc_attr / wp_kses_post depending on context */
                                         <div class="updated below-h2" id="message"><p>Items deleted:  <?php echo esc_attr($deleted_row_count); ?></p></div>
```

### ⚫ XSS — `helper/wc-integration.php:1503` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/helper/wc-integration.php
+++ b/helper/wc-integration.php
@@ -1503 +1503 @@
+                                        // FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
                                         <input type="hidden" name="page" value="<?php echo esc_attr($_REQUEST['page']); ?>"/>
```

### ⚫ SQLI — `helper/wc-integration.php:1751` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/helper/wc-integration.php
+++ b/helper/wc-integration.php
@@ -1751 +1751 @@
+               // FIX: $wpdb->prepare( "... WHERE col = %s", $this )   /* never interpolate raw */
                $this->items = $wpdb->get_results($wpdb->prepare("SELECT * FROM $table_name WHERE source='".$source."' ORDER BY $orderby $order LIMIT %d OFFSET %d", $per_page, $paged * $per_page), ARRAY_A);
```

---

```
======================================
Round Summary

Target:          sms-alert
Version:         3.9.7
Finding:         xss via echo
Status:          inconclusive_authgated
Candidates:      5  FalsePositives(x-verified): 11
Root Cause:      <a href="<?php echo $_SERVER['HTTP_REFERER']; ?>" style="margin-top:20px; margin
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
