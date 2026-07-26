# Vulnerability Scan Report — `pw-woocommerce-gift-cards` v2.46

- Generated: 2026-07-26 04:19:28Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `f10ba7242e1c516219a25fff3b26ae6706fbfc02df64e4330ae9e5307d5bc757`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟣 authz_review | 3 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `includes/pwgc-functions.php:82` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/pwgc-functions.php
+++ b/includes/pwgc-functions.php
@@ -82 +82 @@
+        // FIX: esc_html( $selected )   /* or esc_attr / wp_kses_post depending on context */
         echo ( $selected ) ? $output : '';
```

### ⚪ XSS — `templates/woocommerce/single-product/add-to-cart/pw-gift-card-before-add-to-cart-quantity.php:110` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/templates/woocommerce/single-product/add-to-cart/pw-gift-card-before-add-to-cart-quantity.php
+++ b/templates/woocommerce/single-product/add-to-cart/pw-gift-card-before-add-to-cart-quantity.php
@@ -110 +110 @@
+// FIX: esc_html( $selected )   /* or esc_attr / wp_kses_post depending on context */
 <div id="pwgc-purchase-container" style="<?php echo $selected ? '' : 'display: none;'; ?>">
```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/pw-gift-cards-admin.php:202` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:pw-gift-cards-save_design`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_save_design() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/pw-gift-cards-admin.php:203` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:pw-gift-cards-reset_design`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_reset_design() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/pw-gift-cards-admin.php:207` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:pw-gift-cards-hide_paypal_ipn_pdt_bug_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax ajax_hide_paypal_ipn_pdt_bug_notice() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `admin/ui/sections/balances.php:32` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/ui/sections/balances.php
+++ b/admin/ui/sections/balances.php
@@ -32 +32 @@
+        // FIX: esc_html( $_GET['card_number'] )   /* or esc_attr / wp_kses_post depending on context */
         <input type="text" id="pwgc-balance-search" name="card_number" autocomplete="off" placeholder="<?php _e( 'Gift card number or recipient email (leave blank for all)', 'pw-woocommerce-gift-cards' ); ?>" value="<?php echo isset( $_GET['card_number'] ) ? esc_html( stripslashes( $_GET['card_number'] ) ) : ''; ?>">
```

---

```
======================================
Round Summary

Target:          pw-woocommerce-gift-cards
Version:         2.46
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      5  FalsePositives(x-verified): 1
Root Cause:      echo ( $selected ) ? $output : '';
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
