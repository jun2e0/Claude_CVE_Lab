# Vulnerability Scan Report — `blockonomics-bitcoin-payments` v3.9.1

- Generated: 2026-07-27 02:07:50Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ebcaf6929ee82c7bcbb429c092e5163b541a46fda3b5c52540e78a37d4fff3aa`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟡 likely_true_positive_semgrep | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `templates/blockonomics_nojs_crypto_options.php:13` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/templates/blockonomics_nojs_crypto_options.php
+++ b/templates/blockonomics_nojs_crypto_options.php
@@ -13 +13 @@
+              // FIX: esc_html( $order_id )   /* or esc_attr / wp_kses_post depending on context */
               <td align="left"><a href="?show_order=<?php echo $order_id;?>&crypto=btc" style="width: 100%;"><img src="<?php echo plugins_url('img', dirname(__FILE__));?>/btc.png" class="rotateimgbtc" alt="Bitcoin Logo"> <h3>Bitcoin</h3> <span class="bnomics-select-crypto-button"><button type="button" class="btn btn-lg bnomics-select-crypto-code">btc</button></span></a></td>
```

### 🟠 XSS — `templates/blockonomics_nojs_crypto_options.php:16` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/templates/blockonomics_nojs_crypto_options.php
+++ b/templates/blockonomics_nojs_crypto_options.php
@@ -16 +16 @@
+              // FIX: esc_html( $order_id )   /* or esc_attr / wp_kses_post depending on context */
               <td align="left"><a href="?show_order=<?php echo $order_id;?>&crypto=bch" style="width: 100%;"><img src="<?php echo plugins_url('img', dirname(__FILE__));?>/bch.png" class="rotateimgbch" alt="Bitcoin Cash Logo"> <h3>Bitcoin Cash</h3> <span class="bnomics-select-crypto-button"><button type="button" class="btn btn-lg bnomics-select-crypto-code">bch</button></span></a></td>
```

### 🟡 XSS — `templates/blockonomics_nojs_payment_confirmation.php:14` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/templates/blockonomics_nojs_payment_confirmation.php
+++ b/templates/blockonomics_nojs_payment_confirmation.php
@@ -14 +14 @@
+// FIX: esc_html( $order['order_id'] )   /* or esc_attr / wp_kses_post depending on context */
 echo '<div class="bnomics-order-id"><span class="bnomics-order-number">ORDER #'. $order['order_id'] .'</span></div><br><p>Payment has not been detected yet</p><a href="?show_order='. $order['order_id'].'&crypto='.$order['crypto'].'">Click here to go back</a>';
```

---

```
======================================
Round Summary

Target:          blockonomics-bitcoin-payments
Version:         3.9.1
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      <td align="left"><a href="?show_order=<?php echo $order_id;?>&crypto=btc" style=
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
