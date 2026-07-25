# Vulnerability Scan Report — `leyka` v3.32.3

- Generated: 2026-07-25 03:04:23Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `53de8c0fa0b9b38627caaab4a19a41b5bdc93ed8b8b99939f2c75ad3c826f83d`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 56 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 9 |
| ⚪ needs_review | 11 |
| ⚫ likely_false_positive | 153 |

## Findings (candidates / confirmed)

### 🟠 XSS — `gateways/chronopay/leyka-class-chronopay-gateway.php:161` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/gateways/chronopay/leyka-class-chronopay-gateway.php
+++ b/gateways/chronopay/leyka-class-chronopay-gateway.php
@@ -161 +161 @@
+                // FIX: esc_html( $message )   /* or esc_attr / wp_kses_post depending on context */
                 $message .= "POST:\n\r".print_r($_POST, true)."\n\r\n\r";
```

### 🟠 XSS — `gateways/chronopay/leyka-class-chronopay-gateway.php:162` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/gateways/chronopay/leyka-class-chronopay-gateway.php
+++ b/gateways/chronopay/leyka-class-chronopay-gateway.php
@@ -162 +162 @@
+                // FIX: esc_html( $message )   /* or esc_attr / wp_kses_post depending on context */
                 $message .= "GET:\n\r".print_r($_GET, true)."\n\r\n\r";
```

### 🟠 XSS — `gateways/chronopay/leyka-class-chronopay-gateway.php:163` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/gateways/chronopay/leyka-class-chronopay-gateway.php
+++ b/gateways/chronopay/leyka-class-chronopay-gateway.php
@@ -163 +163 @@
+                // FIX: esc_html( $message )   /* or esc_attr / wp_kses_post depending on context */
                 $message .= "SERVER:\n\r".print_r(apply_filters('leyka_notification_server_data', $_SERVER), true)."\n\r\n\r";
```

### 🟠 XSS — `gateways/chronopay/leyka-class-chronopay-gateway.php:164` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/gateways/chronopay/leyka-class-chronopay-gateway.php
+++ b/gateways/chronopay/leyka-class-chronopay-gateway.php
@@ -164 +164 @@
+                // FIX: esc_html( $message )   /* or esc_attr / wp_kses_post depending on context */
                 $message .= "IP: ".print_r($client_ip, true)."\n\r\n\r";
```

### 🟠 XSS — `gateways/chronopay/leyka-class-chronopay-gateway.php:165` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/gateways/chronopay/leyka-class-chronopay-gateway.php
+++ b/gateways/chronopay/leyka-class-chronopay-gateway.php
@@ -165 +165 @@
+                // FIX: esc_html( $message )   /* or esc_attr / wp_kses_post depending on context */
                 $message .= "Chronopay IP setting value: ".print_r(leyka_options()->opt('chronopay_ip'),true)."\n\r\n\r";
```

### 🟠 XSS — `gateways/chronopay/leyka-class-chronopay-gateway.php:189` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/gateways/chronopay/leyka-class-chronopay-gateway.php
+++ b/gateways/chronopay/leyka-class-chronopay-gateway.php
@@ -189 +189 @@
+                // FIX: esc_html( $message )   /* or esc_attr / wp_kses_post depending on context */
                 $message .= "POST:\n\r".print_r($_POST, true)."\n\r\n\r";
```

### 🟠 XSS — `gateways/chronopay/leyka-class-chronopay-gateway.php:190` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/gateways/chronopay/leyka-class-chronopay-gateway.php
+++ b/gateways/chronopay/leyka-class-chronopay-gateway.php
@@ -190 +190 @@
+                // FIX: esc_html( $message )   /* or esc_attr / wp_kses_post depending on context */
                 $message .= "GET:\n\r".print_r($_GET, true)."\n\r\n\r";
```

### 🟠 XSS — `gateways/chronopay/leyka-class-chronopay-gateway.php:191` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/gateways/chronopay/leyka-class-chronopay-gateway.php
+++ b/gateways/chronopay/leyka-class-chronopay-gateway.php
@@ -191 +191 @@
+                // FIX: esc_html( $message )   /* or esc_attr / wp_kses_post depending on context */
                 $message .= "SERVER:\n\r".print_r(apply_filters('leyka_notification_server_data', $_SERVER), true)."\n\r\n\r";
```

### 🟠 XSS — `gateways/chronopay/leyka-class-chronopay-gateway.php:211` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/gateways/chronopay/leyka-class-chronopay-gateway.php
+++ b/gateways/chronopay/leyka-class-chronopay-gateway.php
@@ -211 +211 @@
+                // FIX: esc_html( $message )   /* or esc_attr / wp_kses_post depending on context */
                 $message .= "POST:\n\r".print_r($_POST, true)."\n\r\n\r";
```

### 🟠 XSS — `gateways/chronopay/leyka-class-chronopay-gateway.php:212` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/gateways/chronopay/leyka-class-chronopay-gateway.php
+++ b/gateways/chronopay/leyka-class-chronopay-gateway.php
@@ -212 +212 @@
+                // FIX: esc_html( $message )   /* or esc_attr / wp_kses_post depending on context */
                 $message .= "GET:\n\r".print_r($_GET, true)."\n\r\n\r";
```

### 🟠 XSS — `gateways/chronopay/leyka-class-chronopay-gateway.php:213` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/gateways/chronopay/leyka-class-chronopay-gateway.php
+++ b/gateways/chronopay/leyka-class-chronopay-gateway.php
@@ -213 +213 @@
+                // FIX: esc_html( $message )   /* or esc_attr / wp_kses_post depending on context */
                 $message .= "SERVER:\n\r".print_r(apply_filters('leyka_notification_server_data', $_SERVER), true)."\n\r\n\r";
```

### 🟠 XSS — `gateways/chronopay/leyka-class-chronopay-gateway.php:236` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/gateways/chronopay/leyka-class-chronopay-gateway.php
+++ b/gateways/chronopay/leyka-class-chronopay-gateway.php
@@ -236 +236 @@
+                // FIX: esc_html( $message )   /* or esc_attr / wp_kses_post depending on context */
                 $message .= "POST:\n\r".print_r($_POST, true)."\n\r\n\r";
```

### 🟠 XSS — `gateways/chronopay/leyka-class-chronopay-gateway.php:237` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/gateways/chronopay/leyka-class-chronopay-gateway.php
+++ b/gateways/chronopay/leyka-class-chronopay-gateway.php
@@ -237 +237 @@
+                // FIX: esc_html( $message )   /* or esc_attr / wp_kses_post depending on context */
                 $message .= "GET:\n\r".print_r($_GET, true)."\n\r\n\r";
```

### 🟠 XSS — `gateways/chronopay/leyka-class-chronopay-gateway.php:238` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/gateways/chronopay/leyka-class-chronopay-gateway.php
+++ b/gateways/chronopay/leyka-class-chronopay-gateway.php
@@ -238 +238 @@
+                // FIX: esc_html( $message )   /* or esc_attr / wp_kses_post depending on context */
                 $message .= "SERVER:\n\r".print_r(apply_filters('leyka_notification_server_data', $_SERVER), true)."\n\r\n\r";
```

### 🟠 XSS — `gateways/cp/leyka-class-cp-gateway.php:268` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/gateways/cp/leyka-class-cp-gateway.php
+++ b/gateways/cp/leyka-class-cp-gateway.php
@@ -268 +268 @@
+                    // FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
                     "POST:\n\r".print_r($_POST, true)."\n\r\n\r".
```

### 🟠 XSS — `gateways/cp/leyka-class-cp-gateway.php:269` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/gateways/cp/leyka-class-cp-gateway.php
+++ b/gateways/cp/leyka-class-cp-gateway.php
@@ -269 +269 @@
+                    // FIX: esc_html( $_GET )   /* or esc_attr / wp_kses_post depending on context */
                     "GET:\n\r".print_r($_GET, true)."\n\r\n\r".
```

### 🟠 XSS — `gateways/cp/leyka-class-cp-gateway.php:320` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/gateways/cp/leyka-class-cp-gateway.php
+++ b/gateways/cp/leyka-class-cp-gateway.php
@@ -320 +320 @@
+                                // FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
                                 "POST:\n\r".print_r($_POST, true)."\n\r\n\r".
```

### 🟠 XSS — `gateways/cp/leyka-class-cp-gateway.php:321` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/gateways/cp/leyka-class-cp-gateway.php
+++ b/gateways/cp/leyka-class-cp-gateway.php
@@ -321 +321 @@
+                                // FIX: esc_html( $_GET )   /* or esc_attr / wp_kses_post depending on context */
                                 "GET:\n\r".print_r($_GET, true)."\n\r\n\r".
```

### 🟠 XSS — `gateways/liqpay/leyka-class-liqpay-gateway.php:286` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/gateways/liqpay/leyka-class-liqpay-gateway.php
+++ b/gateways/liqpay/leyka-class-liqpay-gateway.php
@@ -286 +286 @@
+                // FIX: esc_html( $message )   /* or esc_attr / wp_kses_post depending on context */
                 $message .= "THEIR_DATA:\n\r".print_r($data, true)."\n\r\n\r";
```

### 🟠 XSS — `gateways/liqpay/leyka-class-liqpay-gateway.php:287` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/gateways/liqpay/leyka-class-liqpay-gateway.php
+++ b/gateways/liqpay/leyka-class-liqpay-gateway.php
@@ -287 +287 @@
+                // FIX: esc_html( $message )   /* or esc_attr / wp_kses_post depending on context */
                 $message .= "THEIR_SIGNATURE:\n\r".print_r($_POST['signature'], true)."\n\r\n\r";
```

### 🟠 XSS — `gateways/liqpay/leyka-class-liqpay-gateway.php:288` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/gateways/liqpay/leyka-class-liqpay-gateway.php
+++ b/gateways/liqpay/leyka-class-liqpay-gateway.php
@@ -288 +288 @@
+                // FIX: esc_html( $message )   /* or esc_attr / wp_kses_post depending on context */
                 $message .= "CALCULATED_SIGNATURE:\n\r".print_r($signature, true)."\n\r\n\r";
```

### 🟠 XSS — `gateways/liqpay/leyka-class-liqpay-gateway.php:290` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/gateways/liqpay/leyka-class-liqpay-gateway.php
+++ b/gateways/liqpay/leyka-class-liqpay-gateway.php
@@ -290 +290 @@
+                // FIX: esc_html( $message )   /* or esc_attr / wp_kses_post depending on context */
                 $message .= "THEIR_POST:\n\r".print_r($_POST, true)."\n\r\n\r";
```

### 🟠 XSS — `gateways/liqpay/leyka-class-liqpay-gateway.php:291` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/gateways/liqpay/leyka-class-liqpay-gateway.php
+++ b/gateways/liqpay/leyka-class-liqpay-gateway.php
@@ -291 +291 @@
+                // FIX: esc_html( $message )   /* or esc_attr / wp_kses_post depending on context */
                 $message .= "GET:\n\r".print_r($_GET, true)."\n\r\n\r";
```

### 🟠 XSS — `gateways/liqpay/leyka-class-liqpay-gateway.php:292` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/gateways/liqpay/leyka-class-liqpay-gateway.php
+++ b/gateways/liqpay/leyka-class-liqpay-gateway.php
@@ -292 +292 @@
+                // FIX: esc_html( $message )   /* or esc_attr / wp_kses_post depending on context */
                 $message .= "SERVER:\n\r".print_r($_SERVER, true)."\n\r\n\r";
```

### 🟠 XSS — `gateways/mixplat/leyka-class-mixplat-gateway.php:675` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/gateways/mixplat/leyka-class-mixplat-gateway.php
+++ b/gateways/mixplat/leyka-class-mixplat-gateway.php
@@ -675 +675 @@
+                // FIX: esc_html( $message )   /* or esc_attr / wp_kses_post depending on context */
                 $message .= "CALLBACK TYPE: ".print_r(empty($response['request']) ? '-' : $response['request'], true)."\n\r\n\r";
```

### 🟠 XSS — `gateways/mixplat/leyka-class-mixplat-gateway.php:676` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/gateways/mixplat/leyka-class-mixplat-gateway.php
+++ b/gateways/mixplat/leyka-class-mixplat-gateway.php
@@ -676 +676 @@
+                // FIX: esc_html( $message )   /* or esc_attr / wp_kses_post depending on context */
                 $message .= "THEIR POST:\n\r".print_r($_POST, true)."\n\r\n\r";
```

### 🟠 XSS — `gateways/mixplat/leyka-class-mixplat-gateway.php:677` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/gateways/mixplat/leyka-class-mixplat-gateway.php
+++ b/gateways/mixplat/leyka-class-mixplat-gateway.php
@@ -677 +677 @@
+                // FIX: esc_html( $message )   /* or esc_attr / wp_kses_post depending on context */
                 $message .= "GET:\n\r".print_r($_GET, true)."\n\r\n\r";
```

### 🟠 XSS — `gateways/mixplat/leyka-class-mixplat-gateway.php:678` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/gateways/mixplat/leyka-class-mixplat-gateway.php
+++ b/gateways/mixplat/leyka-class-mixplat-gateway.php
@@ -678 +678 @@
+                // FIX: esc_html( $message )   /* or esc_attr / wp_kses_post depending on context */
                 $message .= "SERVER:\n\r".print_r(apply_filters('leyka_notification_server_data', $_SERVER), true)."\n\r\n\r";
```

### 🟠 XSS — `gateways/mixplat/leyka-class-mixplat-gateway.php:679` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/gateways/mixplat/leyka-class-mixplat-gateway.php
+++ b/gateways/mixplat/leyka-class-mixplat-gateway.php
@@ -679 +679 @@
+                // FIX: esc_html( $message )   /* or esc_attr / wp_kses_post depending on context */
                 $message .= "THEIR JSON:\n\r".print_r($json_string, true)."\n\r\n\r";
```

### 🟠 XSS — `gateways/mixplat/leyka-class-mixplat-gateway.php:680` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/gateways/mixplat/leyka-class-mixplat-gateway.php
+++ b/gateways/mixplat/leyka-class-mixplat-gateway.php
@@ -680 +680 @@
+                // FIX: esc_html( $message )   /* or esc_attr / wp_kses_post depending on context */
                 $message .= "THEIR JSON DECODED:\n\r".print_r(json_decode($json_string), true)."\n\r\n\r";
```

### 🟠 XSS — `gateways/paymaster/leyka-class-paymaster-gateway.php:116` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/gateways/paymaster/leyka-class-paymaster-gateway.php
+++ b/gateways/paymaster/leyka-class-paymaster-gateway.php
@@ -116 +116 @@
+                // FIX: esc_html( $message )   /* or esc_attr / wp_kses_post depending on context */
                 $message .= "THEIR_POST:\n\r" . print_r($_POST, true) . "\n\r\n\r";
```

### 🟠 XSS — `gateways/paymaster/leyka-class-paymaster-gateway.php:117` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/gateways/paymaster/leyka-class-paymaster-gateway.php
+++ b/gateways/paymaster/leyka-class-paymaster-gateway.php
@@ -117 +117 @@
+                // FIX: esc_html( $message )   /* or esc_attr / wp_kses_post depending on context */
                 $message .= "GET:\n\r" . print_r($_GET, true) . "\n\r\n\r";
```

### 🟠 XSS — `gateways/paymaster/leyka-class-paymaster-gateway.php:118` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/gateways/paymaster/leyka-class-paymaster-gateway.php
+++ b/gateways/paymaster/leyka-class-paymaster-gateway.php
@@ -118 +118 @@
+                // FIX: esc_html( $message )   /* or esc_attr / wp_kses_post depending on context */
                 $message .= "SERVER:\n\r" . print_r(apply_filters('leyka_notification_server_data', $_SERVER), true) . "\n\r\n\r";
```

### 🟠 XSS — `gateways/paymaster/leyka-class-paymaster-gateway.php:141` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/gateways/paymaster/leyka-class-paymaster-gateway.php
+++ b/gateways/paymaster/leyka-class-paymaster-gateway.php
@@ -141 +141 @@
+                // FIX: esc_html( $message )   /* or esc_attr / wp_kses_post depending on context */
                 $message .= "THEIR_POST:\n\r" . print_r($_POST, true) . "\n\r\n\r";
```

### 🟠 XSS — `gateways/paymaster/leyka-class-paymaster-gateway.php:142` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/gateways/paymaster/leyka-class-paymaster-gateway.php
+++ b/gateways/paymaster/leyka-class-paymaster-gateway.php
@@ -142 +142 @@
+                // FIX: esc_html( $message )   /* or esc_attr / wp_kses_post depending on context */
                 $message .= "GET:\n\r" . print_r($_GET, true) . "\n\r\n\r";
```

### 🟠 XSS — `gateways/paymaster/leyka-class-paymaster-gateway.php:143` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/gateways/paymaster/leyka-class-paymaster-gateway.php
+++ b/gateways/paymaster/leyka-class-paymaster-gateway.php
@@ -143 +143 @@
+                // FIX: esc_html( $message )   /* or esc_attr / wp_kses_post depending on context */
                 $message .= "SERVER:\n\r" . print_r($_SERVER, true) . "\n\r\n\r";
```

### 🟠 XSS — `gateways/paymaster/leyka-class-paymaster-gateway.php:172` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/gateways/paymaster/leyka-class-paymaster-gateway.php
+++ b/gateways/paymaster/leyka-class-paymaster-gateway.php
@@ -172 +172 @@
+                    // FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
                     ."POST:\n\r".print_r($_POST, true)."\n\r\n\r"
```

### 🟠 XSS — `gateways/paymaster/leyka-class-paymaster-gateway.php:173` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/gateways/paymaster/leyka-class-paymaster-gateway.php
+++ b/gateways/paymaster/leyka-class-paymaster-gateway.php
@@ -173 +173 @@
+                    // FIX: esc_html( $_GET )   /* or esc_attr / wp_kses_post depending on context */
                     ."GET:\n\r".print_r($_GET, true)."\n\r\n\r"
```

### 🟠 XSS — `gateways/paymaster/leyka-class-paymaster-gateway.php:175` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/gateways/paymaster/leyka-class-paymaster-gateway.php
+++ b/gateways/paymaster/leyka-class-paymaster-gateway.php
@@ -175 +175 @@
+                    // FIX: esc_html( $_REQUEST['SignatureValue'] )   /* or esc_attr / wp_kses_post depending on context */
                     ."Signature from request:\n\r".print_r($_REQUEST['SignatureValue'], true)."\n\r\n\r"
```

### 🟠 XSS — `gateways/paymaster/leyka-class-paymaster-gateway.php:176` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/gateways/paymaster/leyka-class-paymaster-gateway.php
+++ b/gateways/paymaster/leyka-class-paymaster-gateway.php
@@ -176 +176 @@
+                    // FIX: esc_html( $sign )   /* or esc_attr / wp_kses_post depending on context */
                     ."Signature calculated:\n\r".print_r($sign, true)."\n\r\n\r";
```

### 🟠 XSS — `gateways/payselection/leyka-class-payselection-gateway.php:333` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/gateways/payselection/leyka-class-payselection-gateway.php
+++ b/gateways/payselection/leyka-class-payselection-gateway.php
@@ -333 +333 @@
+                // FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
                 ."POST:\n\r".print_r($_POST, true)."\n\r\n\r"
```

### 🟠 XSS — `gateways/payselection/leyka-class-payselection-gateway.php:334` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/gateways/payselection/leyka-class-payselection-gateway.php
+++ b/gateways/payselection/leyka-class-payselection-gateway.php
@@ -334 +334 @@
+                // FIX: esc_html( $_GET )   /* or esc_attr / wp_kses_post depending on context */
                 ."GET:\n\r".print_r($_GET, true)."\n\r\n\r"
```

### 🟠 XSS — `gateways/payselection/leyka-class-payselection-gateway.php:357` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/gateways/payselection/leyka-class-payselection-gateway.php
+++ b/gateways/payselection/leyka-class-payselection-gateway.php
@@ -357 +357 @@
+                // FIX: esc_html( $message )   /* or esc_attr / wp_kses_post depending on context */
                 $message .= "POST:\n\r".print_r($_POST, true)."\n\r\n\r";
```

### 🟠 XSS — `gateways/payselection/leyka-class-payselection-gateway.php:358` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/gateways/payselection/leyka-class-payselection-gateway.php
+++ b/gateways/payselection/leyka-class-payselection-gateway.php
@@ -358 +358 @@
+                // FIX: esc_html( $message )   /* or esc_attr / wp_kses_post depending on context */
                 $message .= "GET:\n\r".print_r($_GET, true)."\n\r\n\r";
```

### 🟠 XSS — `gateways/payselection/leyka-class-payselection-gateway.php:359` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/gateways/payselection/leyka-class-payselection-gateway.php
+++ b/gateways/payselection/leyka-class-payselection-gateway.php
@@ -359 +359 @@
+                // FIX: esc_html( $message )   /* or esc_attr / wp_kses_post depending on context */
                 $message .= "SERVER:\n\r".print_r(apply_filters('leyka_notification_server_data', $_SERVER), true)."\n\r\n\r";
```

### 🟠 XSS — `gateways/robokassa/leyka-class-robokassa-gateway.php:268` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/gateways/robokassa/leyka-class-robokassa-gateway.php
+++ b/gateways/robokassa/leyka-class-robokassa-gateway.php
@@ -268 +268 @@
+                // FIX: esc_html( $message )   /* or esc_attr / wp_kses_post depending on context */
                 $message .= "THEIR_POST:\n\r".print_r($_POST, true)."\n\r\n\r";
```

### 🟠 XSS — `gateways/robokassa/leyka-class-robokassa-gateway.php:269` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/gateways/robokassa/leyka-class-robokassa-gateway.php
+++ b/gateways/robokassa/leyka-class-robokassa-gateway.php
@@ -269 +269 @@
+                // FIX: esc_html( $message )   /* or esc_attr / wp_kses_post depending on context */
                 $message .= "GET:\n\r".print_r($_GET, true)."\n\r\n\r";
```

### 🟠 XSS — `gateways/robokassa/leyka-class-robokassa-gateway.php:270` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/gateways/robokassa/leyka-class-robokassa-gateway.php
+++ b/gateways/robokassa/leyka-class-robokassa-gateway.php
@@ -270 +270 @@
+                // FIX: esc_html( $message )   /* or esc_attr / wp_kses_post depending on context */
                 $message .= "SERVER:\n\r".print_r(apply_filters('leyka_notification_server_data', $_SERVER), true)."\n\r\n\r";
```

### 🟠 XSS — `gateways/robokassa/leyka-class-robokassa-gateway.php:303` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/gateways/robokassa/leyka-class-robokassa-gateway.php
+++ b/gateways/robokassa/leyka-class-robokassa-gateway.php
@@ -303 +303 @@
+                // FIX: esc_html( $message )   /* or esc_attr / wp_kses_post depending on context */
                 $message .= "POST:\n\r".print_r($_POST,true)."\n\r\n\r";
```

### 🟠 XSS — `gateways/robokassa/leyka-class-robokassa-gateway.php:304` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/gateways/robokassa/leyka-class-robokassa-gateway.php
+++ b/gateways/robokassa/leyka-class-robokassa-gateway.php
@@ -304 +304 @@
+                // FIX: esc_html( $message )   /* or esc_attr / wp_kses_post depending on context */
                 $message .= "GET:\n\r".print_r($_GET,true)."\n\r\n\r";
```

### 🟠 XSS — `gateways/robokassa/leyka-class-robokassa-gateway.php:305` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/gateways/robokassa/leyka-class-robokassa-gateway.php
+++ b/gateways/robokassa/leyka-class-robokassa-gateway.php
@@ -305 +305 @@
+                // FIX: esc_html( $message )   /* or esc_attr / wp_kses_post depending on context */
                 $message .= "SERVER:\n\r".print_r(apply_filters('leyka_notification_server_data', $_SERVER),true)."\n\r\n\r";
```

### 🟠 XSS — `gateways/robokassa/leyka-class-robokassa-gateway.php:306` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/gateways/robokassa/leyka-class-robokassa-gateway.php
+++ b/gateways/robokassa/leyka-class-robokassa-gateway.php
@@ -306 +306 @@
+                // FIX: esc_html( $message )   /* or esc_attr / wp_kses_post depending on context */
                 $message .= "Signature from request:\n\r".print_r($_REQUEST['SignatureValue'], true)."\n\r\n\r";
```

### 🟠 XSS — `gateways/robokassa/leyka-class-robokassa-gateway.php:307` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/gateways/robokassa/leyka-class-robokassa-gateway.php
+++ b/gateways/robokassa/leyka-class-robokassa-gateway.php
@@ -307 +307 @@
+                // FIX: esc_html( $message )   /* or esc_attr / wp_kses_post depending on context */
                 $message .= "Signature calculated:\n\r".print_r($sign, true)."\n\r\n\r";
```

### 🟠 XSS — `gateways/stripe/leyka-class-stripe-gateway.php:264` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/gateways/stripe/leyka-class-stripe-gateway.php
+++ b/gateways/stripe/leyka-class-stripe-gateway.php
@@ -264 +264 @@
+                    // FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
                     "POST:\n\r".print_r($_POST, true)."\n\r\n\r".
```

### 🟠 XSS — `gateways/stripe/leyka-class-stripe-gateway.php:265` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/gateways/stripe/leyka-class-stripe-gateway.php
+++ b/gateways/stripe/leyka-class-stripe-gateway.php
@@ -265 +265 @@
+                    // FIX: esc_html( $_GET )   /* or esc_attr / wp_kses_post depending on context */
                     "GET:\n\r".print_r($_GET, true)."\n\r\n\r".
```

### 🟠 XSS — `gateways/yandex_phyz/leyka-class-yandex_phyz-gateway.php:133` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/gateways/yandex_phyz/leyka-class-yandex_phyz-gateway.php
+++ b/gateways/yandex_phyz/leyka-class-yandex_phyz-gateway.php
@@ -133 +133 @@
+		// FIX: esc_html( $call_type )   /* or esc_attr / wp_kses_post depending on context */
 		error_log_yandex_phyz("\n\n---- $call_type (".gmdate('d.m.Y H:i:s').") ----\n\n".print_r($_REQUEST, true));
```

### 🟢 LFI — `inc/leyka-core.php:451` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/inc/leyka-core.php
+++ b/inc/leyka-core.php
@@ -451 +451 @@
+// FIX: use an allowlist; validate_file($init_file) and restrict to a known base dir
 require_once( $init_file . '.php' );
```

### 🔵 FILE_UPLOAD — `inc/leyka-ajax.php:1476` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches wp_handle_upload, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/leyka-ajax.php
+++ b/inc/leyka-ajax.php
@@ -1476 +1476 @@
+    // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
     $uploaded_file = wp_handle_upload($data['files'], ['test_form' => false,]);
```

### ⚪ LFI — `extensions/unisender/lib/UnisenderApi.php:451` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/extensions/unisender/lib/UnisenderApi.php
+++ b/extensions/unisender/lib/UnisenderApi.php
@@ -451 +451 @@
+            // FIX: use an allowlist; validate_file($result) and restrict to a known base dir
             $result = @file_get_contents($host.$url, false, $context);
```

### ⚪ DESERIALIZE — `gateways/chronopay/leyka-class-chronopay-gateway.php:500` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/gateways/chronopay/leyka-class-chronopay-gateway.php
+++ b/gateways/chronopay/leyka-class-chronopay-gateway.php
@@ -500 +500 @@
+        // FIX: json_decode($response_vars) OR unserialize($response_vars, ['allowed_classes' => false])
         $response_vars = maybe_unserialize($donation->gateway_response);
```

### ⚪ OPEN_REDIRECT — `gateways/mixplat/leyka-class-mixplat-gateway.php:401` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/gateways/mixplat/leyka-class-mixplat-gateway.php
+++ b/gateways/mixplat/leyka-class-mixplat-gateway.php
@@ -401 +401 @@
+                // FIX: wp_safe_redirect( wp_validate_redirect( $response['redirect_url'], home_url() ) )
                 wp_redirect( empty($response['redirect_url']) ? leyka_get_success_page_url() : $response['redirect_url'] );
```

### ⚪ XSS — `gateways/paypal/leyka-class-paypal-gateway.php:1416` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/gateways/paypal/leyka-class-paypal-gateway.php
+++ b/gateways/paypal/leyka-class-paypal-gateway.php
@@ -1416 +1416 @@
+                        // FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
                         __("Leyka reported about an IPN processing error: the 'txn_id' parameter is missing.\n\nIPN POST data: %s", 'leyka').print_r($_POST, 1),
```

### ⚪ DESERIALIZE — `gateways/paypal/leyka-class-paypal-gateway.php:1661` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/gateways/paypal/leyka-class-paypal-gateway.php
+++ b/gateways/paypal/leyka-class-paypal-gateway.php
@@ -1661 +1661 @@
+        // FIX: json_decode($response_vars) OR unserialize($response_vars, ['allowed_classes' => false])
         $response_vars = maybe_unserialize($donation->gateway_response);
```

### ⚪ DESERIALIZE — `gateways/sber/leyka-class-sber-gateway.php:396` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/gateways/sber/leyka-class-sber-gateway.php
+++ b/gateways/sber/leyka-class-sber-gateway.php
@@ -396 +396 @@
+        // FIX: json_decode($vars) OR unserialize($vars, ['allowed_classes' => false])
         $vars = maybe_unserialize($donation->gateway_response);
```

### ⚪ DESERIALIZE — `gateways/webpay/leyka-class-webpay-gateway.php:333` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/gateways/webpay/leyka-class-webpay-gateway.php
+++ b/gateways/webpay/leyka-class-webpay-gateway.php
@@ -333 +333 @@
+        // FIX: json_decode($response) OR unserialize($response, ['allowed_classes' => false])
         $response = maybe_unserialize($donation->gateway_response);
```

### ⚪ DESERIALIZE — `gateways/yandex/leyka-class-yandex-gateway.php:677` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/gateways/yandex/leyka-class-yandex-gateway.php
+++ b/gateways/yandex/leyka-class-yandex-gateway.php
@@ -677 +677 @@
+                // FIX: json_decode($donation) OR unserialize($donation, ['allowed_classes' => false])
                 $donation->gateway_response : maybe_unserialize($donation->gateway_response);
```

### ⚪ LFI — `inc/admin-templates/leyka-admin-donations-list-page.php:91` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/admin-templates/leyka-admin-donations-list-page.php
+++ b/inc/admin-templates/leyka-admin-donations-list-page.php
@@ -91 +91 @@
+                                        // FIX: use an allowlist; validate_file($filter_value) and restrict to a known base dir
                                         leyka_get_campaigns_list(['include' => $filter_value]) : [];
```

### ⚪ LFI — `inc/admin-templates/leyka-admin-donors-list-page.php:77` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/admin-templates/leyka-admin-donors-list-page.php
+++ b/inc/admin-templates/leyka-admin-donors-list-page.php
@@ -77 +77 @@
+                                    // FIX: use an allowlist; validate_file($campaigns) and restrict to a known base dir
                                     <?php $campaigns = $filter_value ? leyka_get_campaigns_list(['include' => $filter_value]) : [];
```

### ⚪ LFI — `inc/admin-templates/leyka-admin-donors-list-page.php:99` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/admin-templates/leyka-admin-donors-list-page.php
+++ b/inc/admin-templates/leyka-admin-donors-list-page.php
@@ -99 +99 @@
+                                            // FIX: use an allowlist; validate_file($filter_value) and restrict to a known base dir
                                             'include'    => $filter_value,
```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/leyka-ajax.php:260` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:leyka_set_campaign_photo`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax leyka_set_campaign_photo() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/leyka-ajax.php:285` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:leyka_set_campaign_attachment`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax leyka_set_campaign_attachment() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/leyka-ajax.php:300` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:leyka_set_campaign_template`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax leyka_set_campaign_template() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/leyka-ajax.php:329` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:leyka_edit_campaign_slug`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax leyka_edit_campaign_slug() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/leyka-ajax.php:845` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:leyka_reset_campaign_attachment`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax leyka_reset_campaign_attachment() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/leyka-ajax.php:873` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:leyka_usage_stats_y`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax leyka_usage_stats_y() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/leyka-ajax.php:1465` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:leyka_close_dashboard_banner`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Authenticated ajax leyka_close_dashboard_banner() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/leyka-ajax.php:1499` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:leyka_files_upload`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax leyka_files_upload() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/leyka-ajax.php:1597` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:leyka_support_packages_set_no_campaign_behavior`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax leyka_support_packages_set_no_campaign_behavior() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `gateways/dolyame/leyka-class-dolyame-gateway.php:164` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/gateways/dolyame/leyka-class-dolyame-gateway.php
+++ b/gateways/dolyame/leyka-class-dolyame-gateway.php
@@ -164 +164 @@
+        // FIX: use an allowlist; validate_file($response) and restrict to a known base dir
         $response = file_get_contents('php://input');
```

### ⚫ LFI — `gateways/mixplat/leyka-class-mixplat-gateway.php:530` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/gateways/mixplat/leyka-class-mixplat-gateway.php
+++ b/gateways/mixplat/leyka-class-mixplat-gateway.php
@@ -530 +530 @@
+        // FIX: use an allowlist; validate_file($json_string) and restrict to a known base dir
         $json_string = file_get_contents('php://input');
```

### ⚫ LFI — `gateways/mixplat/lib/MixplatCallback.php:23` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/gateways/mixplat/lib/MixplatCallback.php
+++ b/gateways/mixplat/lib/MixplatCallback.php
@@ -23 +23 @@
+            // FIX: use an allowlist; validate_file($this) and restrict to a known base dir
             $this->postData = file_get_contents("php://input");
```

### ⚫ LFI — `gateways/paypal/leyka-paypal-tools-ipn-verificator.php:63` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/gateways/paypal/leyka-paypal-tools-ipn-verificator.php
+++ b/gateways/paypal/leyka-paypal-tools-ipn-verificator.php
@@ -63 +63 @@
+        // FIX: use an allowlist; validate_file($keyval) and restrict to a known base dir
         foreach (explode('&', file_get_contents('php://input')) as $keyval) {
```

### ⚫ LFI — `gateways/payselection/leyka-class-payselection-gateway.php:306` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/gateways/payselection/leyka-class-payselection-gateway.php
+++ b/gateways/payselection/leyka-class-payselection-gateway.php
@@ -306 +306 @@
+        // FIX: use an allowlist; validate_file($data) and restrict to a known base dir
         $data = file_get_contents('php://input');
```

### ⚫ LFI — `gateways/qiwi/includes/Leyka_Qiwi_Gateway_Web_Hook.php:13` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/gateways/qiwi/includes/Leyka_Qiwi_Gateway_Web_Hook.php
+++ b/gateways/qiwi/includes/Leyka_Qiwi_Gateway_Web_Hook.php
@@ -13 +13 @@
+        // FIX: use an allowlist; validate_file($data_decode) and restrict to a known base dir
         $data_decode = json_decode(file_get_contents('php://input'), true);
```

### ⚫ LFI — `gateways/rbk/leyka-class-rbk-gateway.php:216` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/gateways/rbk/leyka-class-rbk-gateway.php
+++ b/gateways/rbk/leyka-class-rbk-gateway.php
@@ -216 +216 @@
+        // FIX: use an allowlist; validate_file($data) and restrict to a known base dir
         $data = file_get_contents('php://input');
```

### ⚫ LFI — `gateways/stripe/leyka-class-stripe-gateway.php:280` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/gateways/stripe/leyka-class-stripe-gateway.php
+++ b/gateways/stripe/leyka-class-stripe-gateway.php
@@ -280 +280 @@
+        // FIX: use an allowlist; validate_file($payload) and restrict to a known base dir
         $payload = @file_get_contents('php://input');
```

### ⚫ LFI — `gateways/tinkoff/leyka-class-tinkoff-gateway.php:391` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/gateways/tinkoff/leyka-class-tinkoff-gateway.php
+++ b/gateways/tinkoff/leyka-class-tinkoff-gateway.php
@@ -391 +391 @@
+        // FIX: use an allowlist; validate_file($response) and restrict to a known base dir
         $response = file_get_contents('php://input');
```

### ⚫ LFI — `gateways/yandex/leyka-class-yandex-gateway.php:431` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/gateways/yandex/leyka-class-yandex-gateway.php
+++ b/gateways/yandex/leyka-class-yandex-gateway.php
@@ -431 +431 @@
+                // FIX: use an allowlist; validate_file($notification) and restrict to a known base dir
                 $notification = json_decode(file_get_contents('php://input'), true);
```

### ⚫ XSS — `inc/leyka-core.php:908` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc/leyka-core.php
+++ b/inc/leyka-core.php
@@ -908 +908 @@
+                // FIX: esc_html( $_GET['tst'] )   /* or esc_attr / wp_kses_post depending on context */
                 echo empty($_GET['tst']) ?
```

### ⚫ XSS — `inc/leyka-core.php:913` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/inc/leyka-core.php
+++ b/inc/leyka-core.php
@@ -913 +913 @@
+                    // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
                     '<pre>'.print_r($this->_get_usage_stats($_REQUEST), 1).'</pre>';
```

### ⚫ LFI — `gateways/paypal/leyka-class-paypal-gateway.php:1048` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/gateways/paypal/leyka-class-paypal-gateway.php
+++ b/gateways/paypal/leyka-class-paypal-gateway.php
@@ -1048 +1048 @@
+                    // FIX: use an allowlist; validate_file($body) and restrict to a known base dir
                     $body = file_get_contents('php://input');
```

### ⚫ XSS — `extensions/merchandise/leyka-class-merchandise-extension.php:631` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/extensions/merchandise/leyka-class-merchandise-extension.php
+++ b/extensions/merchandise/leyka-class-merchandise-extension.php
@@ -631 +631 @@
+        // FIX: esc_html( $is_template )   /* or esc_attr / wp_kses_post depending on context */
         <div id="<?php echo esc_attr( $is_template || !$placeholders['id'] ? 'item-' . leyka_get_random_string(4) : $placeholders['id'] ); ?>" class="multi-valued-item-box field-box <?php echo esc_attr( $is_template ? 'item-template' : '' ); ?> <?php echo esc_attr( $boxes_status );?>" style="<?php echo wp_kses_post( $is_template ? 'display: none;' : '' );?>">
```

### ⚫ XSS — `extensions/support-packages/leyka-class-support-packages-extension.php:278` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/extensions/support-packages/leyka-class-support-packages-extension.php
+++ b/extensions/support-packages/leyka-class-support-packages-extension.php
@@ -278 +278 @@
+        // FIX: esc_html( $placeholders['id'] )   /* or esc_attr / wp_kses_post depending on context */
         <div id="<?php echo esc_attr( $placeholders['id'] ? 'item-'.$placeholders['id'] : 'item-'.leyka_get_random_string(4) ); ?>" class="multi-valued-item-box package-box <?php echo esc_attr( $is_template ? 'item-template' : '' );?> <?php echo esc_attr( $boxes_status );?>" <?php echo wp_kses_post( $is_template ? 'style="display: none;"' : '' ); ?>>
```

### ⚫ XSS — `gateways/chronopay/leyka-class-chronopay-gateway.php:525` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/gateways/chronopay/leyka-class-chronopay-gateway.php
+++ b/gateways/chronopay/leyka-class-chronopay-gateway.php
@@ -525 +525 @@
+                    // FIX: esc_html( $donation )   /* or esc_attr / wp_kses_post depending on context */
                     <input type="text" id="chronopay-customer-id" name="chronopay-customer-id" placeholder="<?php esc_attr_e('Enter Chronopay Customer ID', 'leyka');?>" value="<?php echo esc_attr( $donation->chronopay_customer_id );?>">
```

### ⚫ XSS — `gateways/chronopay/leyka-class-chronopay-gateway.php:527` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/gateways/chronopay/leyka-class-chronopay-gateway.php
+++ b/gateways/chronopay/leyka-class-chronopay-gateway.php
@@ -527 +527 @@
+                    // FIX: esc_html( $donation )   /* or esc_attr / wp_kses_post depending on context */
                     <span class="fake-input"><?php echo esc_html( $donation->chronopay_customer_id );?></span>
```

### ⚫ XSS — `gateways/chronopay/leyka-class-chronopay-gateway.php:535` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/gateways/chronopay/leyka-class-chronopay-gateway.php
+++ b/gateways/chronopay/leyka-class-chronopay-gateway.php
@@ -535 +535 @@
+                    // FIX: esc_html( $donation )   /* or esc_attr / wp_kses_post depending on context */
                     <input type="text" id="chronopay-transaction-id" name="chronopay-transaction-id" placeholder="<?php esc_attr_e('Enter Chronopay Transaction ID', 'leyka');?>" value="<?php echo esc_attr( $donation->chronopay_transaction_id );?>">
```

### ⚫ XSS — `gateways/chronopay/leyka-class-chronopay-gateway.php:537` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/gateways/chronopay/leyka-class-chronopay-gateway.php
+++ b/gateways/chronopay/leyka-class-chronopay-gateway.php
@@ -537 +537 @@
+                    // FIX: esc_html( $donation )   /* or esc_attr / wp_kses_post depending on context */
                     <span class="fake-input"><?php echo esc_attr( $donation->chronopay_transaction_id );?></span>
```

### ⚫ XSS — `gateways/cp/leyka-class-cp-gateway.php:762` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/gateways/cp/leyka-class-cp-gateway.php
+++ b/gateways/cp/leyka-class-cp-gateway.php
@@ -762 +762 @@
+                    // FIX: esc_html( $init_recurring_donation )   /* or esc_attr / wp_kses_post depending on context */
                     <?php echo esc_html( $init_recurring_donation->recurring_is_active ? __('yes', 'leyka') : __('no', 'leyka') );
```

### ⚫ XSS — `gateways/cp/leyka-class-cp-gateway.php:766` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/gateways/cp/leyka-class-cp-gateway.php
+++ b/gateways/cp/leyka-class-cp-gateway.php
@@ -766 +766 @@
+                    // FIX: esc_html( $init_recurring_donation )   /* or esc_attr / wp_kses_post depending on context */
                     echo ' ('.wp_kses_post( sprintf(__('canceled on %s', 'leyka'), gmdate(get_option('date_format').', '.get_option('time_format'), $init_recurring_donation->recurring_cancel_date)) ) .')';
```

### ⚫ XSS — `gateways/paymaster/leyka-class-paymaster-gateway.php:243` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/gateways/paymaster/leyka-class-paymaster-gateway.php
+++ b/gateways/paymaster/leyka-class-paymaster-gateway.php
@@ -243 +243 @@
+            // FIX: esc_html( $inv_id )   /* or esc_attr / wp_kses_post depending on context */
             die ( 'OK' . esc_html( $inv_id ) );
```

### ⚫ XSS — `gateways/paypal/leyka-class-paypal-gateway.php:1716` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/gateways/paypal/leyka-class-paypal-gateway.php
+++ b/gateways/paypal/leyka-class-paypal-gateway.php
@@ -1716 +1716 @@
+                // FIX: esc_html( $donation )   /* or esc_attr / wp_kses_post depending on context */
                 <input type="text" id="paypal-token" name="paypal-token" placeholder="<?php esc_attr_e('Enter PayPal token', 'leyka');?>" value="<?php echo esc_attr( $donation->paypal_token );?>">
```

### ⚫ XSS — `gateways/paypal/leyka-class-paypal-gateway.php:1718` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/gateways/paypal/leyka-class-paypal-gateway.php
+++ b/gateways/paypal/leyka-class-paypal-gateway.php
@@ -1718 +1718 @@
+                // FIX: esc_html( $donation )   /* or esc_attr / wp_kses_post depending on context */
                 <span class="fake-input"><?php echo esc_html( $donation->paypal_token );?></span>
```

### ⚫ XSS — `gateways/paypal/leyka-class-paypal-gateway.php:1726` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/gateways/paypal/leyka-class-paypal-gateway.php
+++ b/gateways/paypal/leyka-class-paypal-gateway.php
@@ -1726 +1726 @@
+                // FIX: esc_html( $donation )   /* or esc_attr / wp_kses_post depending on context */
                 <input type="text" id="paypal-correlation-id" name="paypal-correlation-id" placeholder="<?php esc_attr_e('Enter PayPal correlation ID', 'leyka');?>" value="<?php echo esc_attr( $donation->paypal_correlation_id );?>">
```

### ⚫ XSS — `gateways/paypal/leyka-class-paypal-gateway.php:1728` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/gateways/paypal/leyka-class-paypal-gateway.php
+++ b/gateways/paypal/leyka-class-paypal-gateway.php
@@ -1728 +1728 @@
+                // FIX: esc_html( $donation )   /* or esc_attr / wp_kses_post depending on context */
                 <span class="fake-input"><?php echo esc_html( $donation->paypal_correlation_id );?></span>
```

### ⚫ XSS — `gateways/paypal/leyka-class-paypal-gateway.php:1736` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/gateways/paypal/leyka-class-paypal-gateway.php
+++ b/gateways/paypal/leyka-class-paypal-gateway.php
@@ -1736 +1736 @@
+                // FIX: esc_html( $donation )   /* or esc_attr / wp_kses_post depending on context */
                 <input type="text" id="paypal-payment-id" name="paypal-payment-id" placeholder="<?php esc_attr_e('Enter PayPal payment ID', 'leyka');?>" value="<?php echo esc_attr( $donation->paypal_payment_id );?>">
```

### ⚫ XSS — `gateways/paypal/leyka-class-paypal-gateway.php:1738` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/gateways/paypal/leyka-class-paypal-gateway.php
+++ b/gateways/paypal/leyka-class-paypal-gateway.php
@@ -1738 +1738 @@
+                // FIX: esc_html( $donation )   /* or esc_attr / wp_kses_post depending on context */
                 <span class="fake-input"><?php echo esc_html($donation->paypal_payment_id);?></span>
```

### ⚫ XSS — `gateways/paypal/leyka-class-paypal-gateway.php:1746` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/gateways/paypal/leyka-class-paypal-gateway.php
+++ b/gateways/paypal/leyka-class-paypal-gateway.php
@@ -1746 +1746 @@
+                // FIX: esc_html( $donation )   /* or esc_attr / wp_kses_post depending on context */
                 <input type="text" id="paypal-payer-id" name="paypal-token" placeholder="<?php esc_attr_e('Enter PayPal Payer ID', 'leyka');?>" value="<?php echo esc_attr( $donation->paypal_payer_id );?>">
```

### ⚫ XSS — `gateways/paypal/leyka-class-paypal-gateway.php:1748` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/gateways/paypal/leyka-class-paypal-gateway.php
+++ b/gateways/paypal/leyka-class-paypal-gateway.php
@@ -1748 +1748 @@
+                // FIX: esc_html( $donation )   /* or esc_attr / wp_kses_post depending on context */
                 <span class="fake-input"><?php echo esc_html( $donation->paypal_payer_id );?></span>
```

### ⚫ XSS — `gateways/paypal/leyka-class-paypal-gateway.php:1756` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/gateways/paypal/leyka-class-paypal-gateway.php
+++ b/gateways/paypal/leyka-class-paypal-gateway.php
@@ -1756 +1756 @@
+                    // FIX: esc_html( $donation )   /* or esc_attr / wp_kses_post depending on context */
                     <input type="text" id="paypal-sale-id" name="paypal-token" placeholder="<?php esc_attr_e('Enter PayPal Sale ID', 'leyka');?>" value="<?php echo esc_attr( $donation->paypal_sale_id );?>">
```

### ⚫ XSS — `gateways/paypal/leyka-class-paypal-gateway.php:1758` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/gateways/paypal/leyka-class-paypal-gateway.php
+++ b/gateways/paypal/leyka-class-paypal-gateway.php
@@ -1758 +1758 @@
+                    // FIX: esc_html( $donation )   /* or esc_attr / wp_kses_post depending on context */
                     <span class="fake-input"><?php echo esc_html( $donation->paypal_sale_id );?></span>
```

### ⚫ XSS — `gateways/paypal/leyka-class-paypal-gateway.php:1775` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/gateways/paypal/leyka-class-paypal-gateway.php
+++ b/gateways/paypal/leyka-class-paypal-gateway.php
@@ -1775 +1775 @@
+                // FIX: esc_html( $donation )   /* or esc_attr / wp_kses_post depending on context */
                 <span class="fake-input"><?php echo esc_html( $donation->paypal_billing_plan_id );?></span>
```

### ⚫ XSS — `gateways/paypal/leyka-class-paypal-gateway.php:1780` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/gateways/paypal/leyka-class-paypal-gateway.php
+++ b/gateways/paypal/leyka-class-paypal-gateway.php
@@ -1780 +1780 @@
+                // FIX: esc_html( $donation )   /* or esc_attr / wp_kses_post depending on context */
                 <span class="fake-input"><?php echo esc_html( $donation->paypal_billing_agreement_id );?></span>
```

### ⚫ XSS — `gateways/robokassa/leyka-class-robokassa-gateway.php:368` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/gateways/robokassa/leyka-class-robokassa-gateway.php
+++ b/gateways/robokassa/leyka-class-robokassa-gateway.php
@@ -368 +368 @@
+            // FIX: esc_html( $inv_id )   /* or esc_attr / wp_kses_post depending on context */
             die( 'OK' . esc_html( $inv_id ) );
```

### ⚫ XSS — `gateways/sber/leyka-class-sber-gateway.php:425` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/gateways/sber/leyka-class-sber-gateway.php
+++ b/gateways/sber/leyka-class-sber-gateway.php
@@ -425 +425 @@
+                    // FIX: esc_html( $donation )   /* or esc_attr / wp_kses_post depending on context */
                     <input type="text" id="sber-order-id" name="sber-order-id" placeholder="<?php esc_attr_e('Enter a Sberbank order ID', 'leyka');?>" value="<?php echo esc_attr( $donation->sber_order_id );?>">
```

### ⚫ XSS — `gateways/sber/leyka-class-sber-gateway.php:427` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/gateways/sber/leyka-class-sber-gateway.php
+++ b/gateways/sber/leyka-class-sber-gateway.php
@@ -427 +427 @@
+                    // FIX: esc_html( $donation )   /* or esc_attr / wp_kses_post depending on context */
                     <span class="fake-input"><?php echo esc_attr( $donation->sber_order_id );?></span>
```

### ⚫ XSS — `gateways/sber/leyka-class-sber-gateway.php:443` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/gateways/sber/leyka-class-sber-gateway.php
+++ b/gateways/sber/leyka-class-sber-gateway.php
@@ -443 +443 @@
+                // FIX: esc_html( $donation )   /* or esc_attr / wp_kses_post depending on context */
                 <div class="leyka-ddata-field"><span class="fake-input"><?php echo esc_html( $donation->sber_binding_id );?></span></div>
```

### ⚫ XSS — `gateways/sber/leyka-class-sber-gateway.php:446` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/gateways/sber/leyka-class-sber-gateway.php
+++ b/gateways/sber/leyka-class-sber-gateway.php
@@ -446 +446 @@
+                // FIX: esc_html( $donation )   /* or esc_attr / wp_kses_post depending on context */
                 <div class="leyka-ddata-field"><span class="fake-input"><?php echo esc_html( $donation->sber_client_id );?></span></div>
```

### ⚫ XSS — `gateways/webpay/leyka-class-webpay-gateway.php:392` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/gateways/webpay/leyka-class-webpay-gateway.php
+++ b/gateways/webpay/leyka-class-webpay-gateway.php
@@ -392 +392 @@
+                    // FIX: esc_html( $donation )   /* or esc_attr / wp_kses_post depending on context */
                     <input type="text" id="webpay-order-id" name="webpay-order-id" placeholder="<?php esc_attr_e('Enter WebPay order ID', 'leyka');?>" value="<?php echo esc_attr( $donation->webpay_order_id );?>">
```

### ⚫ XSS — `gateways/webpay/leyka-class-webpay-gateway.php:394` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/gateways/webpay/leyka-class-webpay-gateway.php
+++ b/gateways/webpay/leyka-class-webpay-gateway.php
@@ -394 +394 @@
+                    // FIX: esc_html( $donation )   /* or esc_attr / wp_kses_post depending on context */
                     <span class="fake-input"><?php echo esc_html( $donation->webpay_order_id );?></span>
```

### ⚫ XSS — `gateways/webpay/leyka-class-webpay-gateway.php:402` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/gateways/webpay/leyka-class-webpay-gateway.php
+++ b/gateways/webpay/leyka-class-webpay-gateway.php
@@ -402 +402 @@
+                    // FIX: esc_html( $donation )   /* or esc_attr / wp_kses_post depending on context */
                     <input type="text" id="webpay-transaction-id" name="webpay-transaction-id" placeholder="<?php esc_attr_e('Enter WebPay transaction ID', 'leyka');?>" value="<?php echo esc_attr( $donation->webpay_transaction_id );?>">
```

### ⚫ XSS — `gateways/webpay/leyka-class-webpay-gateway.php:404` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/gateways/webpay/leyka-class-webpay-gateway.php
+++ b/gateways/webpay/leyka-class-webpay-gateway.php
@@ -404 +404 @@
+                    // FIX: esc_html( $donation )   /* or esc_attr / wp_kses_post depending on context */
                     <span class="fake-input"><?php echo esc_html( $donation->webpay_transaction_id );?></span>
```

### ⚫ XSS — `gateways/webpay/leyka-class-webpay-gateway.php:412` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/gateways/webpay/leyka-class-webpay-gateway.php
+++ b/gateways/webpay/leyka-class-webpay-gateway.php
@@ -412 +412 @@
+                    // FIX: esc_html( $donation )   /* or esc_attr / wp_kses_post depending on context */
                     <input type="text" id="webpay-rrn" name="webpay-rrn" placeholder="<?php esc_attr_e('Enter WebPay payment RRN', 'leyka');?>" value="<?php echo esc_attr( $donation->webpay_rrn );?>">
```

### ⚫ XSS — `gateways/webpay/leyka-class-webpay-gateway.php:414` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/gateways/webpay/leyka-class-webpay-gateway.php
+++ b/gateways/webpay/leyka-class-webpay-gateway.php
@@ -414 +414 @@
+                    // FIX: esc_html( $donation )   /* or esc_attr / wp_kses_post depending on context */
                     <span class="fake-input"><?php echo esc_html( $donation->webpay_rrn );?></span>
```

### ⚫ XSS — `gateways/webpay/leyka-class-webpay-gateway.php:422` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/gateways/webpay/leyka-class-webpay-gateway.php
+++ b/gateways/webpay/leyka-class-webpay-gateway.php
@@ -422 +422 @@
+                    // FIX: esc_html( $donation )   /* or esc_attr / wp_kses_post depending on context */
                     <input type="text" id="webpay-approval" name="webpay-approval" placeholder="<?php esc_attr_e('Enter WebPay approval', 'leyka');?>" value="<?php echo esc_attr( $donation->webpay_approval );?>">
```

### ⚫ XSS — `gateways/webpay/leyka-class-webpay-gateway.php:424` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/gateways/webpay/leyka-class-webpay-gateway.php
+++ b/gateways/webpay/leyka-class-webpay-gateway.php
@@ -424 +424 @@
+                    // FIX: esc_html( $donation )   /* or esc_attr / wp_kses_post depending on context */
                     <span class="fake-input"><?php echo esc_html( $donation->webpay_approval );?></span>
```

### ⚫ XSS — `gateways/webpay/leyka-class-webpay-gateway.php:441` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/gateways/webpay/leyka-class-webpay-gateway.php
+++ b/gateways/webpay/leyka-class-webpay-gateway.php
@@ -441 +441 @@
+                    // FIX: esc_html( $donation )   /* or esc_attr / wp_kses_post depending on context */
                     <span class="fake-input"><?php echo esc_html( $donation->webpay_customer_id );?></span>
```

### ⚫ XSS — `gateways/webpay/leyka-class-webpay-gateway.php:446` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/gateways/webpay/leyka-class-webpay-gateway.php
+++ b/gateways/webpay/leyka-class-webpay-gateway.php
@@ -446 +446 @@
+                    // FIX: esc_html( $donation )   /* or esc_attr / wp_kses_post depending on context */
                     <span class="fake-input"><?php echo esc_html( $donation->webpay_recurring_token );?></span>
```

### ⚫ XSS — `gateways/webpay/leyka-class-webpay-gateway.php:451` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/gateways/webpay/leyka-class-webpay-gateway.php
+++ b/gateways/webpay/leyka-class-webpay-gateway.php
@@ -451 +451 @@
+                    // FIX: esc_html( $donation )   /* or esc_attr / wp_kses_post depending on context */
                     <span class="fake-input"><?php echo esc_html( $donation->webpay_card_expiring_date ? gmdate(get_option('date_format'), $donation->webpay_card_expiring_date) : '' );?></span>
```

### ⚫ XSS — `gateways/yandex/leyka-class-yandex-gateway.php:415` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/gateways/yandex/leyka-class-yandex-gateway.php
+++ b/gateways/yandex/leyka-class-yandex-gateway.php
@@ -415 +415 @@
+        // FIX: esc_html( $callback_type )   /* or esc_attr / wp_kses_post depending on context */
         die('<?xml version="1.0" encoding="UTF-8"?><'.esc_attr($callback_type).' performedDatetime="'.esc_attr(gmdate(DATE_ATOM)).'" code="0" invoiceId="' . esc_attr( $invoice_id ) . '" shopId="'.esc_attr(leyka_options()->opt('yandex_shop_id')).'"/>');
```

### ⚫ XSS — `gateways/yandex/leyka-class-yandex-gateway.php:862` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/gateways/yandex/leyka-class-yandex-gateway.php
+++ b/gateways/yandex/leyka-class-yandex-gateway.php
@@ -862 +862 @@
+                // FIX: esc_html( $donation )   /* or esc_attr / wp_kses_post depending on context */
                 <input type="text" id="yandex-invoice-id" name="yandex-invoice-id" placeholder="<?php esc_attr_e('Enter YooKassa invoice ID', 'leyka');?>" value="<?php echo esc_attr( $donation->yandex_invoice_id );?>">
```

### ⚫ XSS — `gateways/yandex/leyka-class-yandex-gateway.php:864` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/gateways/yandex/leyka-class-yandex-gateway.php
+++ b/gateways/yandex/leyka-class-yandex-gateway.php
@@ -864 +864 @@
+                // FIX: esc_html( $donation )   /* or esc_attr / wp_kses_post depending on context */
                 <span class="fake-input"><?php echo esc_html( $donation->yandex_invoice_id );?></span>
```

### ⚫ XSS — `inc/admin-templates/leyka-admin-dashboard-page.php:87` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/admin-templates/leyka-admin-dashboard-page.php
+++ b/inc/admin-templates/leyka-admin-dashboard-page.php
@@ -87 +87 @@
+                        // FIX: esc_html( $interval )   /* or esc_attr / wp_kses_post depending on context */
                         <span><?php echo esc_html( $interval ); ?></span>
```

### ⚫ XSS — `inc/admin-templates/leyka-admin-dashboard-page.php:98` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/admin-templates/leyka-admin-dashboard-page.php
+++ b/inc/admin-templates/leyka-admin-dashboard-page.php
@@ -98 +98 @@
+                                    // FIX: esc_html( $interval_id )   /* or esc_attr / wp_kses_post depending on context */
                                     <a href="<?php echo esc_url( add_query_arg('interval', $interval_id, $current_url) );?>" class="<?php echo esc_attr( $interval_class ); ?>">
```

### ⚫ XSS — `inc/admin-templates/leyka-admin-dashboard-page.php:110` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/admin-templates/leyka-admin-dashboard-page.php
+++ b/inc/admin-templates/leyka-admin-dashboard-page.php
@@ -110 +110 @@
+                                    // FIX: esc_html( $interval_id )   /* or esc_attr / wp_kses_post depending on context */
                                     <a href="<?php echo esc_url( add_query_arg('interval', $interval_id, $current_url) );?>" class="<?php echo esc_attr( $interval_class );?>">
```

### ⚫ XSS — `inc/admin-templates/leyka-admin-dashboard-page.php:130` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/admin-templates/leyka-admin-dashboard-page.php
+++ b/inc/admin-templates/leyka-admin-dashboard-page.php
@@ -130 +130 @@
+                    // FIX: esc_html( $interval )   /* or esc_attr / wp_kses_post depending on context */
                     <a class="plugin-data-interval-reset-btn" href="?page=leyka&interval=<?php echo esc_attr( $interval ); ?>&reset=true">
```

### ⚫ XSS — `inc/admin-templates/leyka-admin-donations-list-page.php:25` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/admin-templates/leyka-admin-donations-list-page.php
+++ b/inc/admin-templates/leyka-admin-donations-list-page.php
@@ -25 +25 @@
+                    // FIX: esc_html( $current_page )   /* or esc_attr / wp_kses_post depending on context */
                     <input type="hidden" name="page" value="<?php echo esc_attr( $current_page );?>">
```

### ⚫ XSS — `inc/admin-templates/leyka-admin-donations-list-page.php:35` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/admin-templates/leyka-admin-donations-list-page.php
+++ b/inc/admin-templates/leyka-admin-donations-list-page.php
@@ -35 +35 @@
+                                    // FIX: esc_html( $filter_value )   /* or esc_attr / wp_kses_post depending on context */
                                     <option value="" <?php echo wp_kses_post( $filter_value ? '' : 'selected="selected"' );?>>
```

### ⚫ XSS — `inc/admin-templates/leyka-admin-donations-list-page.php:41` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/admin-templates/leyka-admin-donations-list-page.php
+++ b/inc/admin-templates/leyka-admin-donations-list-page.php
@@ -41 +41 @@
+                                    // FIX: esc_html( $payment_type )   /* or esc_attr / wp_kses_post depending on context */
                                     <option value="<?php echo esc_attr( $payment_type );?>" <?php selected( $filter_value, $payment_type );?>>
```

### ⚫ XSS — `inc/admin-templates/leyka-admin-donations-list-page.php:54` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/admin-templates/leyka-admin-donations-list-page.php
+++ b/inc/admin-templates/leyka-admin-donations-list-page.php
@@ -54 +54 @@
+                                    // FIX: esc_html( $filter_value )   /* or esc_attr / wp_kses_post depending on context */
                                     <option value="" <?php echo wp_kses_post( $filter_value ? '' : 'selected="selected"' );?>>
```

### ⚫ XSS — `inc/admin-templates/leyka-admin-donations-list-page.php:60` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/admin-templates/leyka-admin-donations-list-page.php
+++ b/inc/admin-templates/leyka-admin-donations-list-page.php
@@ -60 +60 @@
+                                        // FIX: esc_html( $status )   /* or esc_attr / wp_kses_post depending on context */
                                         <option value="<?php echo esc_attr( $status );?>" <?php echo wp_kses_post( $filter_value && $filter_value == $status ? 'selected="selected"' : '' );?>>
```

### ⚫ XSS — `inc/admin-templates/leyka-admin-donations-list-page.php:71` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/admin-templates/leyka-admin-donations-list-page.php
+++ b/inc/admin-templates/leyka-admin-donations-list-page.php
@@ -71 +71 @@
+                                // FIX: esc_html( $date_from )   /* or esc_attr / wp_kses_post depending on context */
                                 <input type="text" id="donation-datetime-from" name="date-from" autocomplete="off" class="leyka-datepicker leyka-selector" data-min-date="-5Y" data-max-date="+0D" value="<?php echo esc_attr( $date_from ); ?>" placeholder="<?php esc_attr_e('dd.mm.yyyy', 'leyka');?>">
```

### ⚫ XSS — `inc/admin-templates/leyka-admin-donations-list-page.php:76` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/admin-templates/leyka-admin-donations-list-page.php
+++ b/inc/admin-templates/leyka-admin-donations-list-page.php
@@ -76 +76 @@
+                                // FIX: esc_html( $date_to )   /* or esc_attr / wp_kses_post depending on context */
                                 <input type="text" id="donation-datetime-to" name="date-to" autocomplete="off" class="leyka-datepicker leyka-selector" data-min-date="-5Y" data-max-date="+0D" value="<?php echo esc_attr( $date_to ); ?>" placeholder="<?php esc_attr_e('dd.mm.yyyy', 'leyka');?>">
```

### ⚫ XSS — `inc/admin-templates/leyka-admin-donations-list-page.php:95` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/admin-templates/leyka-admin-donations-list-page.php
+++ b/inc/admin-templates/leyka-admin-donations-list-page.php
@@ -95 +95 @@
+                                        // FIX: esc_html( $campaign_id )   /* or esc_attr / wp_kses_post depending on context */
                                         <option value="<?php echo esc_attr( $campaign_id );?>" <?php echo is_array($filter_value) && in_array($campaign_id, $filter_value) ? 'selected="selected"' : '';?>>
```

### ⚫ XSS — `inc/admin-templates/leyka-admin-donations-list-page.php:110` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/admin-templates/leyka-admin-donations-list-page.php
+++ b/inc/admin-templates/leyka-admin-donations-list-page.php
@@ -110 +110 @@
+                                    // FIX: esc_html( $filter_value )   /* or esc_attr / wp_kses_post depending on context */
                                     <option value="" <?php echo wp_kses_post( $filter_value ? '' : 'selected="selected"' );?>>
```

### ⚫ XSS — `inc/admin-templates/leyka-admin-donations-list-page.php:128` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/admin-templates/leyka-admin-donations-list-page.php
+++ b/inc/admin-templates/leyka-admin-donations-list-page.php
@@ -128 +128 @@
+                                        // FIX: esc_html( $element['gateway'] )   /* or esc_attr / wp_kses_post depending on context */
                                         <option class="leyka-gateway-entry" value="<?php echo esc_attr( $element['gateway']->id );?>" <?php selected( $filter_value, $element['gateway']->id );?>>
```

### ⚫ XSS — `inc/admin-templates/leyka-admin-donations-list-page.php:134` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/admin-templates/leyka-admin-donations-list-page.php
+++ b/inc/admin-templates/leyka-admin-donations-list-page.php
@@ -134 +134 @@
+                                            // FIX: esc_html( $pm )   /* or esc_attr / wp_kses_post depending on context */
                                             <option class="leyka-pm-entry" value="<?php echo esc_attr( $pm->full_id );?>" <?php selected( $filter_value, $pm->full_id );?>>
```

### ⚫ XSS — `inc/admin-templates/leyka-admin-donations-list-page.php:146` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/admin-templates/leyka-admin-donations-list-page.php
+++ b/inc/admin-templates/leyka-admin-donations-list-page.php
@@ -146 +146 @@
+                                // FIX: esc_html( $donor_name_email )   /* or esc_attr / wp_kses_post depending on context */
                                 <input type="text" name="donor-name-email" class="leyka-donor-name-email-selector leyka-selector autocomplete-input" data-search-donors-in="donations" value="<?php echo esc_attr( $donor_name_email ); ?>" placeholder="<?php esc_attr_e("Donor's name or email", 'leyka');?>">
```

### ⚫ XSS — `inc/admin-templates/leyka-admin-donors-list-page.php:30` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/admin-templates/leyka-admin-donors-list-page.php
+++ b/inc/admin-templates/leyka-admin-donors-list-page.php
@@ -30 +30 @@
+                    // FIX: esc_html( $current_page )   /* or esc_attr / wp_kses_post depending on context */
                     <input type="hidden" name="page" value="<?php echo esc_attr( $current_page ); ?>">
```

### ⚫ XSS — `inc/admin-templates/leyka-admin-donors-list-page.php:40` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/admin-templates/leyka-admin-donors-list-page.php
+++ b/inc/admin-templates/leyka-admin-donors-list-page.php
@@ -40 +40 @@
+                                    // FIX: esc_html( $filter_value )   /* or esc_attr / wp_kses_post depending on context */
                                     <option value="" <?php echo wp_kses_post( $filter_value ? '' : 'selected="selected"' );?>>
```

### ⚫ XSS — `inc/admin-templates/leyka-admin-donors-list-page.php:56` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/admin-templates/leyka-admin-donors-list-page.php
+++ b/inc/admin-templates/leyka-admin-donors-list-page.php
@@ -56 +56 @@
+                                // FIX: esc_html( $donor_name_email )   /* or esc_attr / wp_kses_post depending on context */
                                 <input type="text" name="donor-name-email" class="leyka-donor-name-email-selector leyka-selector" value="<?php echo esc_attr( $donor_name_email );?>" placeholder="<?php esc_attr_e("Donor's name or email", 'leyka');?>">
```

### ⚫ XSS — `inc/admin-templates/leyka-admin-donors-list-page.php:60` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/admin-templates/leyka-admin-donors-list-page.php
+++ b/inc/admin-templates/leyka-admin-donors-list-page.php
@@ -60 +60 @@
+                                // FIX: esc_html( $first_date )   /* or esc_attr / wp_kses_post depending on context */
                                 <input type="text" name="first-date" autocomplete="off" class="leyka-first-donation-date-selector leyka-selector datepicker-ranged-selector" value="<?php echo esc_attr( $first_date );?>" placeholder="<?php esc_attr_e('First payment dates', 'leyka');?>">
```

### ⚫ XSS — `inc/admin-templates/leyka-admin-donors-list-page.php:64` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/admin-templates/leyka-admin-donors-list-page.php
+++ b/inc/admin-templates/leyka-admin-donors-list-page.php
@@ -64 +64 @@
+                                // FIX: esc_html( $last_date )   /* or esc_attr / wp_kses_post depending on context */
                                 <input type="text" name="last-date" autocomplete="off" class="leyka-last-donation-date-selector leyka-selector datepicker-ranged-selector" value="<?php echo esc_attr( $last_date );?>" placeholder="<?php esc_attr_e('Last payment dates', 'leyka');?>">
```

### ⚫ XSS — `inc/admin-templates/leyka-admin-donors-list-page.php:80` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/admin-templates/leyka-admin-donors-list-page.php
+++ b/inc/admin-templates/leyka-admin-donors-list-page.php
@@ -80 +80 @@
+                                        // FIX: esc_html( $campaign_id )   /* or esc_attr / wp_kses_post depending on context */
                                         <option value="<?php echo esc_attr( $campaign_id );?>" <?php echo is_array($filter_value) && in_array($campaign_id, $filter_value) ? 'selected="selected"' : '';?>>
```

### ⚫ XSS — `inc/admin-templates/leyka-admin-donors-list-page.php:107` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/admin-templates/leyka-admin-donors-list-page.php
+++ b/inc/admin-templates/leyka-admin-donors-list-page.php
@@ -107 +107 @@
+                                        // FIX: esc_html( $tag )   /* or esc_attr / wp_kses_post depending on context */
                                         <option value="<?php echo esc_attr( $tag->term_id );?>" <?php echo wp_kses_post( is_array($filter_value) && in_array($tag->term_id, $filter_value) ? 'selected="selected"' : '' );?>>
```

### ⚫ XSS — `inc/admin-templates/leyka-admin-donors-list-page.php:121` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/admin-templates/leyka-admin-donors-list-page.php
+++ b/inc/admin-templates/leyka-admin-donors-list-page.php
@@ -121 +121 @@
+                                    // FIX: esc_html( $filter_value )   /* or esc_attr / wp_kses_post depending on context */
                                     <option value="" <?php echo wp_kses_post( $filter_value ? '' : 'selected="selected"' );?>>
```

### ⚫ XSS — `inc/admin-templates/leyka-admin-donors-list-page.php:131` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/admin-templates/leyka-admin-donors-list-page.php
+++ b/inc/admin-templates/leyka-admin-donors-list-page.php
@@ -131 +131 @@
+                                        // FIX: esc_html( $gateway )   /* or esc_attr / wp_kses_post depending on context */
                                         <option value="<?php echo esc_attr( $gateway->id ); ?>" <?php echo is_array($filter_value) && in_array($gateway->id, $filter_value) ? 'selected="selected"' : '';?> data-active-class="<?php echo esc_attr( $gateway->is_active ? "active-gateway" : "" );?>">
```

### ⚫ XSS — `inc/admin-templates/leyka-admin-recurring-subscription-info-page.php:28` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/admin-templates/leyka-admin-recurring-subscription-info-page.php
+++ b/inc/admin-templates/leyka-admin-recurring-subscription-info-page.php
@@ -28 +28 @@
+        // FIX: esc_html( $donation )   /* or esc_attr / wp_kses_post depending on context */
         <div class="leyka-subscription-status leyka-subscription-<?php echo esc_attr( $donation->recurring_subscription_status ); ?>">
```

### ⚫ XSS — `inc/admin-templates/leyka-admin-recurring-subscription-info-page.php:31` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/admin-templates/leyka-admin-recurring-subscription-info-page.php
+++ b/inc/admin-templates/leyka-admin-recurring-subscription-info-page.php
@@ -31 +31 @@
+            // FIX: esc_html( $donation )   /* or esc_attr / wp_kses_post depending on context */
             echo esc_html_x(mb_ucfirst($donation->recurring_subscription_status), 'Recurring subscription status, singular (like [subscription is] "Active/Non-active/Problematic")', 'leyka'); /** @todo Fix this ambiguous l10n string formulation! */?>
```

### ⚫ XSS — `inc/admin-templates/leyka-admin-recurring-subscriptions-list-page.php:18` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/admin-templates/leyka-admin-recurring-subscriptions-list-page.php
+++ b/inc/admin-templates/leyka-admin-recurring-subscriptions-list-page.php
@@ -18 +18 @@
+                // FIX: esc_html( $current_page )   /* or esc_attr / wp_kses_post depending on context */
                 <input type="hidden" name="page" value="<?php echo esc_attr( $current_page );?>">
```

### ⚫ XSS — `inc/admin-templates/leyka-admin-recurring-subscriptions-list-page.php:40` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/admin-templates/leyka-admin-recurring-subscriptions-list-page.php
+++ b/inc/admin-templates/leyka-admin-recurring-subscriptions-list-page.php
@@ -40 +40 @@
+                // FIX: esc_html( $current_page )   /* or esc_attr / wp_kses_post depending on context */
                 <input type="hidden" name="page" value="<?php echo esc_attr( $current_page );?>">
```

### ⚫ XSS — `inc/admin-templates/leyka-admin-recurring-subscriptions-list-page.php:56` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/admin-templates/leyka-admin-recurring-subscriptions-list-page.php
+++ b/inc/admin-templates/leyka-admin-recurring-subscriptions-list-page.php
@@ -56 +56 @@
+                    // FIX: esc_html( $current_page )   /* or esc_attr / wp_kses_post depending on context */
                     <input type="hidden" name="page" value="<?php echo esc_attr( $current_page ); ?>">
```

### ⚫ XSS — `inc/donations/leyka-class-donations-management.php:1388` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/donations/leyka-class-donations-management.php
+++ b/inc/donations/leyka-class-donations-management.php
@@ -1388 +1388 @@
+                    // FIX: esc_html( $campaign )   /* or esc_attr / wp_kses_post depending on context */
                     <?php echo esc_html( $campaign->id ? $campaign->payment_title : $donation->title );?>
```

### ⚫ XSS — `inc/donations/leyka-class-donations-management.php:1425` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/donations/leyka-class-donations-management.php
+++ b/inc/donations/leyka-class-donations-management.php
@@ -1425 +1425 @@
+                        // FIX: esc_html( $donation )   /* or esc_attr / wp_kses_post depending on context */
                         <input type="text" id="donor-name" name="donor-name" placeholder="<?php esc_attr_e("Enter donor's name, or leave it empty for anonymous donation", 'leyka');?>" value="<?php echo esc_attr( $donation->donor_name );?>">
```

### ⚫ XSS — `inc/donations/leyka-class-donations-management.php:1428` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/donations/leyka-class-donations-management.php
+++ b/inc/donations/leyka-class-donations-management.php
@@ -1428 +1428 @@
+                    // FIX: esc_html( $donation )   /* or esc_attr / wp_kses_post depending on context */
                     <?php echo esc_html( $donation->donor_name ? $donation->donor_name : __('Anonymous', 'leyka') );?>
```

### ⚫ XSS — `inc/donations/leyka-class-donations-management.php:1440` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/donations/leyka-class-donations-management.php
+++ b/inc/donations/leyka-class-donations-management.php
@@ -1440 +1440 @@
+                        // FIX: esc_html( $donation )   /* or esc_attr / wp_kses_post depending on context */
                         <input type="text" id="donor-email" name="donor-email" placeholder="<?php esc_attr_e("Enter donor's email", 'leyka');?>" value="<?php echo esc_attr( sanitize_email( $donation->donor_email ) );?>">
```

### ⚫ XSS — `inc/donations/leyka-class-donations-management.php:1446` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/donations/leyka-class-donations-management.php
+++ b/inc/donations/leyka-class-donations-management.php
@@ -1446 +1446 @@
+                    // FIX: esc_html( $donation )   /* or esc_attr / wp_kses_post depending on context */
                     <?php echo wp_kses_post( $donation->donor_email ? htmlentities($donation->donor_email, ENT_QUOTES, 'UTF-8') : '&ndash;' );?>
```

### ⚫ XSS — `inc/donations/leyka-class-donations-management.php:1491` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/donations/leyka-class-donations-management.php
+++ b/inc/donations/leyka-class-donations-management.php
@@ -1491 +1491 @@
+                            // FIX: esc_html( $donation )   /* or esc_attr / wp_kses_post depending on context */
                             <textarea id="donor-comment" name="donor-comment"><?php echo esc_textarea( $donation->donor_comment ); ?></textarea>
```

### ⚫ XSS — `inc/donations/leyka-class-donations-management.php:1495` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/donations/leyka-class-donations-management.php
+++ b/inc/donations/leyka-class-donations-management.php
@@ -1495 +1495 @@
+                            // FIX: esc_html( $donation )   /* or esc_attr / wp_kses_post depending on context */
                             <span class="fake-input"><?php echo esc_html($donation->donor_comment);?></span>
```

### ⚫ XSS — `inc/donations/leyka-class-donations-management.php:1518` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/donations/leyka-class-donations-management.php
+++ b/inc/donations/leyka-class-donations-management.php
@@ -1518 +1518 @@
+                        // FIX: esc_html( $donation )   /* or esc_attr / wp_kses_post depending on context */
                         <input type="text" id="donation-amount" name="donation-amount" placeholder="<?php esc_attr_e("Enter donation amount", 'leyka');?>" value="<?php echo esc_attr( $donation->amount );?>"> <?php echo esc_html( $donation->currency_label );?>
```

### ⚫ XSS — `inc/donations/leyka-class-donations-management.php:1525` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/donations/leyka-class-donations-management.php
+++ b/inc/donations/leyka-class-donations-management.php
@@ -1525 +1525 @@
+                    // FIX: esc_html( $donation )   /* or esc_attr / wp_kses_post depending on context */
                     <?php echo esc_html( $donation->amount ? $donation->amount.' '.$donation->currency_label : '' );?>
```

### ⚫ XSS — `inc/donations/leyka-class-donations-management.php:1537` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/donations/leyka-class-donations-management.php
+++ b/inc/donations/leyka-class-donations-management.php
@@ -1537 +1537 @@
+                        // FIX: esc_html( $donation )   /* or esc_attr / wp_kses_post depending on context */
                         <input type="text" id="donation-amount-total" name="donation-amount-total" placeholder="<?php esc_attr_e('Enter the donation total amount', 'leyka');?>" value="<?php echo esc_attr( $donation->amount_total ); ?>"> <?php echo esc_html( leyka_get_currency_label() );?><br>
```

### ⚫ XSS — `inc/donations/leyka-class-donations-management.php:1550` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/donations/leyka-class-donations-management.php
+++ b/inc/donations/leyka-class-donations-management.php
@@ -1550 +1550 @@
+                    // FIX: esc_html( $donation )   /* or esc_attr / wp_kses_post depending on context */
                     <?php echo esc_html( $donation->amount_total ? $donation->amount_total.' '.$donation->currency_label : '' );?>
```

### ⚫ XSS — `inc/donations/leyka-class-donations-management.php:1562` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/donations/leyka-class-donations-management.php
+++ b/inc/donations/leyka-class-donations-management.php
@@ -1562 +1562 @@
+                // FIX: esc_html( $s )   /* or esc_attr / wp_kses_post depending on context */
                 echo sprintf(esc_html__('%1$s to %2$s exchange rate', 'leyka'), esc_html( strtoupper($donation->main_currency_id) ), esc_html( strtoupper($donation->currency_id))); ?>:</label>
```

### ⚫ XSS — `inc/donations/leyka-class-donations-management.php:1565` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/donations/leyka-class-donations-management.php
+++ b/inc/donations/leyka-class-donations-management.php
@@ -1565 +1565 @@
+                        // FIX: esc_html( $donation )   /* or esc_attr / wp_kses_post depending on context */
                         <?php echo esc_html( $donation->main_currency_rate );?>
```

### ⚫ XSS — `inc/donations/leyka-class-donations-management.php:1575` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/donations/leyka-class-donations-management.php
+++ b/inc/donations/leyka-class-donations-management.php
@@ -1575 +1575 @@
+                        // FIX: esc_html( $donation )   /* or esc_attr / wp_kses_post depending on context */
                         <input type="text" id="donation-main-currency-amount" name="donation-main-currency-amount" placeholder="<?php esc_attr_e("Enter donation amount in main currency", 'leyka');?>" value="<?php echo esc_attr( $donation->main_currency_amount );?>"> <?php echo esc_html( $donation->main_currency );?>
```

### ⚫ XSS — `inc/donations/leyka-class-donations-management.php:1582` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/donations/leyka-class-donations-management.php
+++ b/inc/donations/leyka-class-donations-management.php
@@ -1582 +1582 @@
+                            // FIX: esc_html( $donation )   /* or esc_attr / wp_kses_post depending on context */
                             <?php echo esc_html( $donation->main_currency_amount ? $donation->main_currency_amount.' '.strtolower($donation->main_currency)  : '' );?>
```

### ⚫ XSS — `inc/donations/leyka-class-donations-management.php:1595` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/donations/leyka-class-donations-management.php
+++ b/inc/donations/leyka-class-donations-management.php
@@ -1595 +1595 @@
+                        // FIX: esc_html( $donation )   /* or esc_attr / wp_kses_post depending on context */
                         <input type="text" id="donation-main-currency-amount-total" name="donation-main-currency-amount-total" placeholder="<?php esc_attr_e('Enter the donation total amount in main currency', 'leyka');?>" value="<?php echo esc_attr( $donation->main_currency_amount_total );?>"> <?php echo esc_html( leyka_get_currency_label() );?><br>
```

### ⚫ XSS — `inc/donations/leyka-class-donations-management.php:1607` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/donations/leyka-class-donations-management.php
+++ b/inc/donations/leyka-class-donations-management.php
@@ -1607 +1607 @@
+                            // FIX: esc_html( $donation )   /* or esc_attr / wp_kses_post depending on context */
                             <?php echo esc_html( $donation->main_currency_amount_total ? $donation->main_currency_amount_total.' '.strtolower($donation->main_currency) : '' );?>
```

### ⚫ XSS — `inc/donations/leyka-class-donations-management.php:1635` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/donations/leyka-class-donations-management.php
+++ b/inc/donations/leyka-class-donations-management.php
@@ -1635 +1635 @@
+                                            // FIX: esc_html( $pm )   /* or esc_attr / wp_kses_post depending on context */
                                             <option value="<?php echo esc_attr( $pm->full_id );?>" <?php echo wp_kses_post( $donation->gateway_id === $gateway->id && $donation->pm_id === $pm->id ? 'selected="selected"' : '' );?>><?php echo esc_html( $pm->name );?></option>
```

### ⚫ XSS — `inc/donations/leyka-class-donations-management.php:1643` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/donations/leyka-class-donations-management.php
+++ b/inc/donations/leyka-class-donations-management.php
@@ -1643 +1643 @@
+                            // FIX: esc_html( $donation )   /* or esc_attr / wp_kses_post depending on context */
                             <option value="custom" <?php echo wp_kses_post( ($donation->gw_id == 'correction' || !$donation->gw_id) && $donation->pm_id ? 'selected="selected"' : '' );?>><?php esc_html_e('Custom payment info', 'leyka');?></option>
```

### ⚫ XSS — `inc/donations/leyka-class-donations-management.php:1650` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/donations/leyka-class-donations-management.php
+++ b/inc/donations/leyka-class-donations-management.php
@@ -1650 +1650 @@
+                        // FIX: esc_html( $css_display )   /* or esc_attr / wp_kses_post depending on context */
                         <input type="text" id="custom-payment-info" name="custom-payment-info" placeholder="<?php esc_attr_e('Enter the donation source info', 'leyka');?>" style="<?php echo esc_attr($css_display);?>" value="<?php echo esc_attr( $donation->gw_id == 'correction' || !$donation->gw_id ? $donation->pm_id : '' ); ?>">
```

### ⚫ XSS — `inc/donations/leyka-class-donations-management.php:1669` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/donations/leyka-class-donations-management.php
+++ b/inc/donations/leyka-class-donations-management.php
@@ -1669 +1669 @@
+                    // FIX: esc_html( $donation )   /* or esc_attr / wp_kses_post depending on context */
                     <span class="fake-input"><?php echo esc_html( $donation->type_label );?></span>
```

### ⚫ XSS — `inc/donations/leyka-class-donations-management.php:1691` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/donations/leyka-class-donations-management.php
+++ b/inc/donations/leyka-class-donations-management.php
@@ -1691 +1691 @@
+                            // FIX: esc_html( $donation )   /* or esc_attr / wp_kses_post depending on context */
                             <a href="<?php echo esc_url( admin_url('admin.php?page=leyka_donation_info&donation='.$donation->init_recurring_donation_id) );?>">
```

### ⚫ XSS — `inc/donations/leyka-class-donations-management.php:1707` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/donations/leyka-class-donations-management.php
+++ b/inc/donations/leyka-class-donations-management.php
@@ -1707 +1707 @@
+                        // FIX: esc_html( $donation )   /* or esc_attr / wp_kses_post depending on context */
                         <input type="text" id="donation-date-view" class="leyka-datepicker" value="<?php echo esc_attr( $donation->date_label );?>" data-min-date="-5Y" data-max-date="+1Y" data-alt-field="#donation-date" data-alt-format="yy-mm-dd">
```

### ⚫ XSS — `inc/donations/leyka-class-donations-management.php:1708` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/donations/leyka-class-donations-management.php
+++ b/inc/donations/leyka-class-donations-management.php
@@ -1708 +1708 @@
+                        // FIX: esc_html( $donation )   /* or esc_attr / wp_kses_post depending on context */
                         <input type="hidden" id="donation-date" name="donation_date" value="<?php echo esc_attr(gmdate('Y-m-d', $donation->date_timestamp));?>">
```

### ⚫ XSS — `inc/donations/leyka-class-donations-management.php:1711` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/donations/leyka-class-donations-management.php
+++ b/inc/donations/leyka-class-donations-management.php
@@ -1711 +1711 @@
+                        // FIX: esc_html( $donation )   /* or esc_attr / wp_kses_post depending on context */
                         <span class="fake-input"><?php echo esc_html( $donation->date_time_label );?></span>
```

### ⚫ XSS — `inc/donations/leyka-class-donations-management.php:1736` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/donations/leyka-class-donations-management.php
+++ b/inc/donations/leyka-class-donations-management.php
@@ -1736 +1736 @@
+                    // FIX: esc_html( $donation )   /* or esc_attr / wp_kses_post depending on context */
                     <span class="fake-input"><?php echo esc_html( $donation->donor_subscription_email ? $donation->donor_subscription_email : __('none') );?></span>
```

### ⚫ XSS — `inc/donations/leyka-class-donations-management.php:1791` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/donations/leyka-class-donations-management.php
+++ b/inc/donations/leyka-class-donations-management.php
@@ -1791 +1791 @@
+                        // FIX: esc_html( $last_donation )   /* or esc_attr / wp_kses_post depending on context */
                         <a class="leyka-error-link" href="<?php echo esc_url( admin_url('admin.php?page=leyka_donation_info&donation=' . ($last_donation ? $last_donation->id : $donation->id ) ) ); ?>">
```

### ⚫ XSS — `inc/donations/leyka-class-donations-management.php:1803` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/donations/leyka-class-donations-management.php
+++ b/inc/donations/leyka-class-donations-management.php
@@ -1803 +1803 @@
+        // FIX: esc_html( $donation )   /* or esc_attr / wp_kses_post depending on context */
         <div class="leyka-subscription-status leyka-subscription-<?php echo esc_attr( $donation->recurring_subscription_status ); ?> recurring-is-active-field">
```

### ⚫ XSS — `inc/donations/leyka-class-donations-management.php:1805` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/donations/leyka-class-donations-management.php
+++ b/inc/donations/leyka-class-donations-management.php
@@ -1805 +1805 @@
+            // FIX: esc_html( $gateway )   /* or esc_attr / wp_kses_post depending on context */
             <input type="checkbox" id="<?php echo esc_attr( $gateway->id ); ?>-recurring-is-active" name="<?php echo esc_attr( $gateway->id ); ?>-recurring-is-active" <?php echo wp_kses_post( $donation->recurring_is_active ? 'checked="true"' : '' ); echo wp_kses_post( $subscription_checkbox_is_interactive ? '' : 'disabled="true"' ); ?> data-donation-id="<?php echo esc_attr( $donation_id ); ?>">
```

### ⚫ XSS — `inc/donations/leyka-class-donations-management.php:1825` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/donations/leyka-class-donations-management.php
+++ b/inc/donations/leyka-class-donations-management.php
@@ -1825 +1825 @@
+                                // FIX: esc_html( $donation )   /* or esc_attr / wp_kses_post depending on context */
                                 <span class="initial-recurrent-date"><?php echo esc_html( gmdate('d.m.Y', $donation->date_timestamp));?></span>
```

### ⚫ XSS — `inc/donations/leyka-class-donations-management.php:1840` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/donations/leyka-class-donations-management.php
+++ b/inc/donations/leyka-class-donations-management.php
@@ -1840 +1840 @@
+                                // FIX: esc_html( $donation )   /* or esc_attr / wp_kses_post depending on context */
                                 <span class="next-recurrent-date"><?php echo esc_html(gmdate('d.m.Y', $donation->next_recurring_date_timestamp));?></span>
```

### ⚫ XSS — `inc/donations/leyka-class-donations-management.php:1887` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/donations/leyka-class-donations-management.php
+++ b/inc/donations/leyka-class-donations-management.php
@@ -1887 +1887 @@
+                    // FIX: esc_html( $campaign )   /* or esc_attr / wp_kses_post depending on context */
                     <?php echo esc_html( $campaign->id ? $campaign->payment_title : $donation->title ); ?>
```

### ⚫ XSS — `inc/donations/leyka-class-donations-management.php:1908` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/donations/leyka-class-donations-management.php
+++ b/inc/donations/leyka-class-donations-management.php
@@ -1908 +1908 @@
+                            // FIX: esc_html( $donation )   /* or esc_attr / wp_kses_post depending on context */
                             <input type="text" id="donor-name" name="donor-name" placeholder="<?php esc_attr_e("Enter donor's name, or leave it empty for anonymous donation", 'leyka');?>" value="<?php echo esc_attr( $donation->donor_name );?>">
```

### ⚫ XSS — `inc/donations/leyka-class-donations-management.php:1911` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/donations/leyka-class-donations-management.php
+++ b/inc/donations/leyka-class-donations-management.php
@@ -1911 +1911 @@
+                    // FIX: esc_html( $donation )   /* or esc_attr / wp_kses_post depending on context */
                     <?php echo esc_html( $donation->donor_name ? $donation->donor_name : __('Anonymous', 'leyka') );?>
```

### ⚫ XSS — `inc/donations/leyka-class-donations-management.php:1923` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/donations/leyka-class-donations-management.php
+++ b/inc/donations/leyka-class-donations-management.php
@@ -1923 +1923 @@
+                            // FIX: esc_html( $donation )   /* or esc_attr / wp_kses_post depending on context */
                             <input type="text" id="donor-email" name="donor-email" placeholder="<?php esc_attr_e("Enter donor's email", 'leyka');?>" value="<?php echo esc_attr( sanitize_email( $donation->donor_email ) );?>">
```

### ⚫ XSS — `inc/donations/leyka-class-donations-management.php:1929` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/donations/leyka-class-donations-management.php
+++ b/inc/donations/leyka-class-donations-management.php
@@ -1929 +1929 @@
+                    // FIX: esc_html( $donation )   /* or esc_attr / wp_kses_post depending on context */
                     <?php echo wp_kses_post( $donation->donor_email ? htmlentities($donation->donor_email, ENT_QUOTES, 'UTF-8') : '&ndash;' );?>
```

### ⚫ XSS — `inc/donations/leyka-class-donations-management.php:1974` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/donations/leyka-class-donations-management.php
+++ b/inc/donations/leyka-class-donations-management.php
@@ -1974 +1974 @@
+                                // FIX: esc_html( $donation )   /* or esc_attr / wp_kses_post depending on context */
                                 <textarea id="donor-comment" name="donor-comment"><?php echo esc_textarea( $donation->donor_comment );?></textarea>
```

### ⚫ XSS — `inc/donations/leyka-class-donations-management.php:1978` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/donations/leyka-class-donations-management.php
+++ b/inc/donations/leyka-class-donations-management.php
@@ -1978 +1978 @@
+                                // FIX: esc_html( $donation )   /* or esc_attr / wp_kses_post depending on context */
                                 <span class="fake-input"><?php echo esc_html($donation->donor_comment);?></span>
```

### ⚫ XSS — `inc/donations/leyka-class-donations-management.php:2006` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/donations/leyka-class-donations-management.php
+++ b/inc/donations/leyka-class-donations-management.php
@@ -2006 +2006 @@
+                // FIX: esc_html( $status )   /* or esc_attr / wp_kses_post depending on context */
                 <option value="<?php echo esc_attr( $status );?>" <?php echo wp_kses_post( ($donation && $donation->status === $status) || ($is_adding_page && $status === 'funded') ? 'selected' : '' );?>>
```

### ⚫ XSS — `inc/donations/leyka-class-donations-management.php:2018` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/donations/leyka-class-donations-management.php
+++ b/inc/donations/leyka-class-donations-management.php
@@ -2018 +2018 @@
+                    // FIX: esc_html( $donation )   /* or esc_attr / wp_kses_post depending on context */
                     <a class="submitdelete deletion" href="<?php echo esc_url( self::get_donation_delete_link($donation) );?>"><?php echo esc_html( !EMPTY_TRASH_DAYS ? __('Delete Permanently') : __('Move to Trash') );?></a>
```

### ⚫ XSS — `inc/donations/leyka-class-donations-management.php:2089` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/donations/leyka-class-donations-management.php
+++ b/inc/donations/leyka-class-donations-management.php
@@ -2089 +2089 @@
+                // FIX: esc_html( $donation )   /* or esc_attr / wp_kses_post depending on context */
                 <div class="leyka-ddata-field"><?php echo esc_html( gmdate(get_option('date_format').' H:i', $donation->donor_email_date) );?></div>
```

### ⚫ XSS — `inc/donations/leyka-class-donations-management.php:2092` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/donations/leyka-class-donations-management.php
+++ b/inc/donations/leyka-class-donations-management.php
@@ -2092 +2092 @@
+			// FIX: esc_html( $donation )   /* or esc_attr / wp_kses_post depending on context */
 			<div class="leyka-ddata-string leyka-no-donor-thanks donor no-thanks" data-donation-id="<?php echo esc_attr( $donation->id );?>" data-nonce="<?php echo esc_attr( wp_create_nonce('leyka_donor_email') );?>">
```

### ⚫ XSS — `inc/donations/leyka-class-donations-management.php:2110` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/donations/leyka-class-donations-management.php
+++ b/inc/donations/leyka-class-donations-management.php
@@ -2110 +2110 @@
+            // FIX: esc_html( $donation )   /* or esc_attr / wp_kses_post depending on context */
             <div class="leyka-ddata-string leyka-no-donor-thanks donor no-thanks" data-donation-id="<?php echo esc_attr( $donation->id );?>" data-nonce="<?php echo esc_attr( wp_create_nonce('leyka_donor_email') );?>">
```

### ⚫ XSS — `inc/leyka-ajax.php:257` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/leyka-ajax.php
+++ b/inc/leyka-ajax.php
@@ -257 +257 @@
+    // FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
     die( wp_json_encode( [ 'status' => 'ok', 'post' => array_map( 'sanitize_text_field', $_POST ), ] ) );
```

### ⚫ XSS — `inc/leyka-ajax.php:297` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/leyka-ajax.php
+++ b/inc/leyka-ajax.php
@@ -297 +297 @@
+    // FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
     die(wp_json_encode(['status' => 'ok', 'post' => array_map( 'sanitize_text_field', $_POST ),]));
```

### ⚫ XSS — `inc/leyka-ajax.php:323` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/leyka-ajax.php
+++ b/inc/leyka-ajax.php
@@ -323 +323 @@
+        // FIX: esc_html( $_POST['slug'] )   /* or esc_attr / wp_kses_post depending on context */
         die(wp_json_encode(['status' => 'ok', 'slug' => sanitize_text_field( $_POST['slug'] ),]));
```

### ⚫ XSS — `inc/leyka-ajax.php:1133` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/leyka-ajax.php
+++ b/inc/leyka-ajax.php
@@ -1133 +1133 @@
+        // FIX: esc_html( $_POST['draw'] )   /* or esc_attr / wp_kses_post depending on context */
         die( wp_json_encode(['draw' => (int) sanitize_text_field( $_POST['draw'] ), 'error' => $e->getMessage()]) );
```

### ⚫ XSS — `inc/leyka-ajax.php:1180` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/leyka-ajax.php
+++ b/inc/leyka-ajax.php
@@ -1180 +1180 @@
+    // FIX: esc_html( $result )   /* or esc_attr / wp_kses_post depending on context */
     die(wp_json_encode($result));
```

### ⚫ XSS — `inc/leyka-ajax.php:1261` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/leyka-ajax.php
+++ b/inc/leyka-ajax.php
@@ -1261 +1261 @@
+    // FIX: esc_html( $result )   /* or esc_attr / wp_kses_post depending on context */
     die(wp_json_encode($result));
```

### ⚫ XSS — `inc/leyka-ajax.php:1276` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/leyka-ajax.php
+++ b/inc/leyka-ajax.php
@@ -1276 +1276 @@
+        // FIX: esc_html( $_POST['draw'] )   /* or esc_attr / wp_kses_post depending on context */
         die( wp_json_encode(['draw' => (int) sanitize_text_field( $_POST['draw'] ), 'error' => __('Incorrect recurring subscription ID given', 'leyka')]) );
```

### ⚫ XSS — `inc/leyka-ajax.php:1282` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/leyka-ajax.php
+++ b/inc/leyka-ajax.php
@@ -1282 +1282 @@
+        // FIX: esc_html( $_POST['draw'] )   /* or esc_attr / wp_kses_post depending on context */
         die( wp_json_encode(['draw' => (int) sanitize_text_field( $_POST['draw'] ), 'error' => $ex->getMessage()]) );
```

### ⚫ XSS — `inc/leyka-ajax.php:1286` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/leyka-ajax.php
+++ b/inc/leyka-ajax.php
@@ -1286 +1286 @@
+        // FIX: esc_html( $_POST['draw'] )   /* or esc_attr / wp_kses_post depending on context */
         die( wp_json_encode(['draw' => (int) sanitize_text_field( $_POST['draw'] ), 'error' => __('ID given is not of a recurring subscription', 'leyka')]) );
```

### ⚫ XSS — `inc/leyka-ajax.php:1380` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/leyka-ajax.php
+++ b/inc/leyka-ajax.php
@@ -1380 +1380 @@
+    // FIX: esc_html( $result )   /* or esc_attr / wp_kses_post depending on context */
     die(wp_json_encode($result));
```

### ⚫ XSS — `inc/leyka-class-campaign.php:124` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/leyka-class-campaign.php
+++ b/inc/leyka-class-campaign.php
@@ -124 +124 @@
+            // FIX: esc_html( $state )   /* or esc_attr / wp_kses_post depending on context */
             <option value="<?php echo esc_attr( $state );?>" <?php selected( $target_state, $state ); ?>>
```

### ⚫ XSS — `inc/leyka-class-payment-form.php:219` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/leyka-class-payment-form.php
+++ b/inc/leyka-class-payment-form.php
@@ -219 +219 @@
+            // FIX: esc_html( $currency )   /* or esc_attr / wp_kses_post depending on context */
             <span class="<?php echo esc_attr( $currency ); ?> amount-variants-container" <?php echo wp_kses_post( $currency == $current_curr ? '' : 'style="display:none;"' ); ?>>
```

### ⚫ XSS — `inc/leyka-class-payment-form.php:228` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/leyka-class-payment-form.php
+++ b/inc/leyka-class-payment-form.php
@@ -228 +228 @@
+                           // FIX: esc_html( $currency )   /* or esc_attr / wp_kses_post depending on context */
                            name="leyka_donation_amount" <?php echo wp_kses_post( $currency == $current_curr ? '' : 'disabled="disabled"' );?>>
```

### ⚫ XSS — `inc/leyka-class-payment-form.php:241` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/leyka-class-payment-form.php
+++ b/inc/leyka-class-payment-form.php
@@ -241 +241 @@
+                // FIX: esc_html( $supported_curr[$current_curr] )   /* or esc_attr / wp_kses_post depending on context */
                 <input type="text" title="<?php esc_attr_e('Specify the amount of your donation', 'leyka');?>" name="leyka_donation_amount" class="donate_amount_flex" value="<?php echo esc_attr($supported_curr[$current_curr]['amount_settings']['flexible']);?>" <?php echo wp_kses_post( $currency == $current_curr ? '' : 'disabled="disabled"' ); ?> placeholder="<?php echo esc_attr( apply_filters('leyka_form_free_amount_placeholder', $supported_curr[$current_curr]['amount_settings']['flexible']));?>">
```

### ⚫ XSS — `inc/leyka-settings-rendering-utils.php:1197` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/leyka-settings-rendering-utils.php
+++ b/inc/leyka-settings-rendering-utils.php
@@ -1197 +1197 @@
+        // FIX: esc_html( $placeholders['id'] )   /* or esc_attr / wp_kses_post depending on context */
         <div id="<?php echo esc_attr( $placeholders['id'] ? : 'item-'.leyka_get_random_string(4) );?>" class="multi-valued-item-box field-box <?php echo esc_attr( $is_template ? 'item-template' : '' );?> <?php echo esc_attr( $closed_class ); ?>" <?php echo wp_kses_post( $is_template ? 'style="display: none;"' : '' );?>>
```

### ⚫ XSS — `inc/settings-pages/leyka-settings-extensions-extension.php:16` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/settings-pages/leyka-settings-extensions-extension.php
+++ b/inc/settings-pages/leyka-settings-extensions-extension.php
@@ -16 +16 @@
+// FIX: esc_html( $extension )   /* or esc_attr / wp_kses_post depending on context */
 <div class="leyka-admin wrap single-settings extension-settings" data-leyka-admin-page-type="extension-settings-page" data-leyka-extension-id="<?php echo esc_attr( $extension->id );?>">
```

### ⚫ XSS — `inc/settings-pages/leyka-settings-payment-gateway.php:18` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/settings-pages/leyka-settings-payment-gateway.php
+++ b/inc/settings-pages/leyka-settings-payment-gateway.php
@@ -18 +18 @@
+// FIX: esc_html( $gateway )   /* or esc_attr / wp_kses_post depending on context */
 <div class="main-area single-gateway-settings gateway-<?php echo esc_attr( $gateway->id );?>">
```

### ⚫ XSS — `inc/settings-pages/leyka-settings-payment-gateway.php:26` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/settings-pages/leyka-settings-payment-gateway.php
+++ b/inc/settings-pages/leyka-settings-payment-gateway.php
@@ -26 +26 @@
+            // FIX: esc_html( $gateway )   /* or esc_attr / wp_kses_post depending on context */
             <h2 class="gateway-header-element"><?php echo esc_html( $gateway->title );?></h2>
```

### ⚫ XSS — `inc/settings-pages/leyka-settings-payment-gateway.php:29` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/settings-pages/leyka-settings-payment-gateway.php
+++ b/inc/settings-pages/leyka-settings-payment-gateway.php
@@ -29 +29 @@
+            // FIX: esc_html( $gateway )   /* or esc_attr / wp_kses_post depending on context */
             <a href="<?php echo esc_url( $gateway->registration_url );?>" class="gateway-link gateway-registration-link" target="_blank">
```

### ⚫ XSS — `inc/settings-pages/leyka-settings-payment-gateway.php:35` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/settings-pages/leyka-settings-payment-gateway.php
+++ b/inc/settings-pages/leyka-settings-payment-gateway.php
@@ -35 +35 @@
+            // FIX: esc_html( $gateway )   /* or esc_attr / wp_kses_post depending on context */
             <a href="<?php echo esc_url( $gateway->docs_url ); ?>" class="gateway-link gateway-docs-link" target="_blank">
```

### ⚫ XSS — `inc/settings-pages/leyka-settings-payment-gateway.php:83` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/settings-pages/leyka-settings-payment-gateway.php
+++ b/inc/settings-pages/leyka-settings-payment-gateway.php
@@ -83 +83 @@
+            // FIX: esc_html( $gateway )   /* or esc_attr / wp_kses_post depending on context */
             <a class="gateway-header-element gateway-wizard-link" href="<?php echo esc_url( $gateway->wizard_url );?>" title="<?php esc_attr_e('Open the gateway setup wizard', 'leyka');?>">
```

### ⚫ XSS — `inc/settings-pages/leyka-settings-payment-gateway.php:102` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/settings-pages/leyka-settings-payment-gateway.php
+++ b/inc/settings-pages/leyka-settings-payment-gateway.php
@@ -102 +102 @@
+                            // FIX: esc_html( $gateway )   /* or esc_attr / wp_kses_post depending on context */
                             <div id="<?php echo esc_attr( $gateway->id."-".$currency );?>" class="settings-block option-block type-checkbox">
```

### ⚫ XSS — `inc/settings-pages/leyka-settings-payment-gateway.php:104` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/settings-pages/leyka-settings-payment-gateway.php
+++ b/inc/settings-pages/leyka-settings-payment-gateway.php
@@ -104 +104 @@
+                                // FIX: esc_html( $gateway )   /* or esc_attr / wp_kses_post depending on context */
                                 <div id="<?php echo esc_attr( $gateway->id."-".$currency.'-wrapper');?>">
```

### ⚫ XSS — `inc/settings-pages/leyka-settings-payment-gateway.php:108` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/settings-pages/leyka-settings-payment-gateway.php
+++ b/inc/settings-pages/leyka-settings-payment-gateway.php
@@ -108 +108 @@
+                                            // FIX: esc_html( $gateway )   /* or esc_attr / wp_kses_post depending on context */
                                             <input type="checkbox" id="<?php echo esc_attr( $gateway->id."-".$currency );?>" class="gw-active-currencies" name="leyka_<?php echo esc_attr( $gateway->id ); ?>_active_currencies[]" value="<?php echo esc_attr( $currency );?>" data-pm-label="<?php echo esc_attr( $gateway->id."-".$currency );?>" data-pm-label-backend="<?php echo esc_attr( $currency );?>" <?php echo in_array($currency, $active_currencies) ? 'checked="checked"' : '';?>> <?php echo esc_html(strtoupper($currency));?>
```

### ⚫ XSS — `inc/settings-pages/leyka-settings-payment-gateway.php:183` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/settings-pages/leyka-settings-payment-gateway.php
+++ b/inc/settings-pages/leyka-settings-payment-gateway.php
@@ -183 +183 @@
+        // FIX: esc_html( $_GET['stage'] )   /* or esc_attr / wp_kses_post depending on context */
         <input type="submit" name="leyka_settings_<?php echo esc_attr( $_GET['stage'] ); ?>_submit" value="<?php esc_attr_e('Save settings', 'leyka');?>" class="button-primary">
```

### ⚫ XSS — `templates/account/reset-password.php:136` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/account/reset-password.php
+++ b/templates/account/reset-password.php
@@ -136 +136 @@
+                                            // FIX: esc_html( $donor )   /* or esc_attr / wp_kses_post depending on context */
                                             <input type="hidden" name="donor_account_email" value="<?php echo esc_attr( $donor );?>">
```

### ⚫ XSS — `templates/account/reset-password.php:137` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/account/reset-password.php
+++ b/templates/account/reset-password.php
@@ -137 +137 @@
+                                            // FIX: esc_html( $code )   /* or esc_attr / wp_kses_post depending on context */
                                             <input type="hidden" name="donor_account_password_reset_code" value="<?php echo esc_attr( $code );?>">
```

---

```
======================================
Round Summary

Target:          leyka
Version:         3.32.3
Finding:         xss via print_r
Status:          likely_true_positive
Candidates:      78  FalsePositives(x-verified): 153
Root Cause:      $message .= "POST:\n\r".print_r($_POST, true)."\n\r\n\r";
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
