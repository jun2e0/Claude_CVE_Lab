# Vulnerability Scan Report — `ultimate-auction` v4.3.4

- Generated: 2026-07-17 16:25:50Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `53ec57bbf46a13b92547678848fe374668260a6b2841284bc43802a29f5251cc`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 2 |
| ⚫ likely_false_positive | 6 |

## Findings (candidates / confirmed)

### 🟡 XSS — `ultimate-auction.php:624` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/ultimate-auction.php
+++ b/ultimate-auction.php
@@ -624 +624 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode( array(
```

### 🟡 XSS — `ultimate-auction.php:669` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/ultimate-auction.php
+++ b/ultimate-auction.php
@@ -669 +669 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode( array(
```

## Cross-verified false positives

### ⚫ XSS — `add-new-auction.php:411` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/add-new-auction.php
+++ b/add-new-auction.php
@@ -411 +411 @@
+		// FIX: esc_html( $_GET['edit_auction'] )   /* or esc_attr / wp_kses_post depending on context */
 		echo "<input type='hidden' value='" . esc_attr( $_GET['edit_auction'] ) . "' name='update_auction'>";
```

### ⚫ XSS — `auction-shortcode.php:114` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/auction-shortcode.php
+++ b/auction-shortcode.php
@@ -114 +114 @@
+		// FIX: esc_html( $set_char )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<br /><br /><a href="' . esc_url( get_permalink() ) . esc_html( $set_char ) . 'ult_auc_id=' . esc_attr( $_GET['ult_auc_id'] ) . '">' . esc_html( __( 'Go Back', 'wdm-ultimate-auction' ) ) . '</a>';
```

### ⚫ XSS — `auction-shortcode.php:651` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/auction-shortcode.php
+++ b/auction-shortcode.php
@@ -651 +651 @@
+											// FIX: esc_html( $wdm_login_url )   /* or esc_attr / wp_kses_post depending on context */
 											<a class="wdm-login-to-place-bid wdm-align-right" href="#" title="<?php esc_attr_e( 'Login', 'wdm-ultimate-auction' ); ?>" data-login-url="<?php echo esc_url( $wdm_login_url ); ?>">
```

### ⚫ XSS — `auction-shortcode.php:800` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/auction-shortcode.php
+++ b/auction-shortcode.php
@@ -800 +800 @@
+									// FIX: esc_html( $wdm_login_url )   /* or esc_attr / wp_kses_post depending on context */
 									<a class="wdm-login-to-buy-now" href="<?php echo esc_url( $wdm_login_url ); ?>" title="<?php esc_html_e( 'Login', 'wdm-ultimate-auction' ); ?>">
```

### ⚫ XSS — `manage-auctions.php:502` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/manage-auctions.php
+++ b/manage-auctions.php
@@ -502 +502 @@
+	// FIX: esc_html( $manage_auction_tab )   /* or esc_attr / wp_kses_post depending on context */
 	<li><a href="?page=manage_auctions&auction_type=live" class="<?php echo $manage_auction_tab == 'live' ? 'current' : ''; ?>"><?php esc_html_e( 'Live Auctions', 'wdm-ultimate-auction' ); ?></a>|</li>
```

### ⚫ XSS — `manage-auctions.php:503` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/manage-auctions.php
+++ b/manage-auctions.php
@@ -503 +503 @@
+	// FIX: esc_html( $manage_auction_tab )   /* or esc_attr / wp_kses_post depending on context */
 	<li><a href="?page=manage_auctions&auction_type=expired" class="<?php echo $manage_auction_tab == 'expired' ? 'current' : ''; ?>"><?php esc_html_e( 'Expired Auctions', 'wdm-ultimate-auction' ); ?></a></li>
```

---

```
======================================
Round Summary

Target:          ultimate-auction
Version:         4.3.4
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      2  FalsePositives(x-verified): 6
Root Cause:      echo wp_json_encode( array(
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
