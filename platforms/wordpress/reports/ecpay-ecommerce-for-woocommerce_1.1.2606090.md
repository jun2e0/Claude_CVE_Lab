# Vulnerability Scan Report — `ecpay-ecommerce-for-woocommerce` v1.1.2606090

- Generated: 2026-07-27 02:09:07Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `379a6943bdbb2f954a3d1497c434dc9d81b8ce09b297cb5a2baa9ffa792cd790`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 15 |
| 🟡 likely_true_positive_semgrep | 1 |
| 🟢 likely_true_positive_dataflow | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `includes/services/logistic/ecpay-logistic-response.php:28` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/services/logistic/ecpay-logistic-response.php
+++ b/includes/services/logistic/ecpay-logistic-response.php
@@ -28 +28 @@
+            // FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
             ecpay_log('選擇超商結果回傳 ' . print_r($_POST, true), 'B00005', $order_id);
```

### 🟠 XSS — `includes/services/logistic/ecpay-logistic-response.php:59` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/services/logistic/ecpay-logistic-response.php
+++ b/includes/services/logistic/ecpay-logistic-response.php
@@ -59 +59 @@
+// FIX: esc_html( $url )   /* or esc_attr / wp_kses_post depending on context */
 echo '        window.location.href = "' . $url . '"; ';
```

### 🟠 XSS — `includes/services/logistic/ecpay-logistic-response.php:187` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/services/logistic/ecpay-logistic-response.php
+++ b/includes/services/logistic/ecpay-logistic-response.php
@@ -187 +187 @@
+                    // FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
                     ecpay_log('轉導 AIO 付款頁 ' . print_r($input, true), 'A00006', $order_id);
```

### 🟠 XSS — `includes/services/logistic/ecpay-logistic-response.php:207` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/services/logistic/ecpay-logistic-response.php
+++ b/includes/services/logistic/ecpay-logistic-response.php
@@ -207 +207 @@
+            // FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
             ecpay_log('後台變更門市結果回傳 ' . print_r($_POST, true), 'B00010', $order_id);
```

### 🟠 XSS — `includes/services/logistic/ecpay-logistic-response.php:315` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/services/logistic/ecpay-logistic-response.php
+++ b/includes/services/logistic/ecpay-logistic-response.php
@@ -315 +315 @@
+                // FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
                 ecpay_log('接收物流貨態回傳 ' . print_r($_POST, true), 'B00020', $order_id);
```

### 🟠 XSS — `includes/services/logistic/ecpay-logistic-response.php:339` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/services/logistic/ecpay-logistic-response.php
+++ b/includes/services/logistic/ecpay-logistic-response.php
@@ -339 +339 @@
+            // FIX: esc_html( $e )   /* or esc_attr / wp_kses_post depending on context */
             ecpay_log('[Exception] ' . '(' . $e->getCode() . ')' . $e->getMessage() . print_r($_POST, true), 'B90020', $order_id ?: $_POST['MerchantTradeNo']);
```

### 🟠 XSS — `includes/services/payment/ecpay-gateway-response.php:46` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/services/payment/ecpay-gateway-response.php
+++ b/includes/services/payment/ecpay-gateway-response.php
@@ -46 +46 @@
+            // FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
             ecpay_log('AIO 付款結果 ' . print_r($_POST, true), 'A00007', $order_id);
```

### 🟠 XSS — `includes/services/payment/ecpay-gateway-response.php:92` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/services/payment/ecpay-gateway-response.php
+++ b/includes/services/payment/ecpay-gateway-response.php
@@ -92 +92 @@
+                                // FIX: esc_html( $note )   /* or esc_attr / wp_kses_post depending on context */
                                 $note = print_r($info, true);
```

### 🟠 XSS — `includes/services/payment/ecpay-gateway-response.php:235` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/services/payment/ecpay-gateway-response.php
+++ b/includes/services/payment/ecpay-gateway-response.php
@@ -235 +235 @@
+                // FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
                 ecpay_log('查無 Woocommerce 訂單資訊 ' . print_r($_POST, true), 'A00015', $order_id);
```

### 🟠 XSS — `includes/services/payment/ecpay-gateway-response.php:354` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/services/payment/ecpay-gateway-response.php
+++ b/includes/services/payment/ecpay-gateway-response.php
@@ -354 +354 @@
+            // FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
             ecpay_log('AIO 付款結果 ' . print_r($_POST, true), 'A00021', $order_id);
```

### 🟠 XSS — `includes/services/payment/ecpay-gateway-response.php:397` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/services/payment/ecpay-gateway-response.php
+++ b/includes/services/payment/ecpay-gateway-response.php
@@ -397 +397 @@
+                                // FIX: esc_html( $note )   /* or esc_attr / wp_kses_post depending on context */
                                 $note = print_r($info, true);
```

### 🟠 XSS — `includes/services/payment/ecpay-gateway-response.php:531` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/services/payment/ecpay-gateway-response.php
+++ b/includes/services/payment/ecpay-gateway-response.php
@@ -531 +531 @@
+                // FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
                 ecpay_log('查無 Woocommerce 訂單資訊(舊版) ' . print_r($_POST, true), 'A00015', $order_id);
```

### 🟠 XSS — `includes/services/payment/woocommerce-gateway-cod.php:102` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/services/payment/woocommerce-gateway-cod.php
+++ b/includes/services/payment/woocommerce-gateway-cod.php
@@ -102 +102 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 ecpay_log('轉導電子地圖 ' . print_r($input, true), 'D00001', $order_id);
```

### 🟠 XSS — `includes/services/payment/woocommerce-gateway-cod.php:138` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/services/payment/woocommerce-gateway-cod.php
+++ b/includes/services/payment/woocommerce-gateway-cod.php
@@ -138 +138 @@
+            // FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
             ecpay_log('貨到付款選擇門市回傳 ' . print_r($_POST, true), 'D00002', $order_id);
```

### 🟠 XSS — `includes/services/payment/woocommerce-gateway-cod.php:216` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/services/payment/woocommerce-gateway-cod.php
+++ b/includes/services/payment/woocommerce-gateway-cod.php
@@ -216 +216 @@
+// FIX: esc_html( $redirect_cvs_map_url )   /* or esc_attr / wp_kses_post depending on context */
 echo '        window.location.href = "' . $redirect_cvs_map_url . '"; ';
```

### 🟡 XSS — `includes/services/logistic/ecpay-logistic-response.php:290` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/services/logistic/ecpay-logistic-response.php
+++ b/includes/services/logistic/ecpay-logistic-response.php
@@ -290 +290 @@
+// FIX: esc_html( $form_map )   /* or esc_attr / wp_kses_post depending on context */
 echo $form_map;
```

### 🟢 OPEN_REDIRECT — `includes/services/payment/woocommerce-gateway-cod.php:201` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/includes/services/payment/woocommerce-gateway-cod.php
+++ b/includes/services/payment/woocommerce-gateway-cod.php
@@ -201 +201 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $order_received_url, home_url() ) )
 wp_redirect($order_received_url);
```

---

```
======================================
Round Summary

Target:          ecpay-ecommerce-for-woocommerce
Version:         1.1.2606090
Finding:         xss via print_r
Status:          likely_true_positive
Candidates:      17  FalsePositives(x-verified): 0
Root Cause:      ecpay_log('選擇超商結果回傳 ' . print_r($_POST, true), 'B00005', $order_id);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
