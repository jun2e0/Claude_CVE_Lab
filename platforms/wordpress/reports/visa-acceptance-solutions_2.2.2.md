# Vulnerability Scan Report — `visa-acceptance-solutions` v2.2.2

- Generated: 2026-08-06 01:12:54Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `f5216c0d2d5c2c70c550b5ba8437447782b66c6a9b97a57f5065151abe2fc57a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 9 |
| 🟢 likely_true_positive_dataflow | 1 |
| ⚫ likely_false_positive | 4 |

## Findings (candidates / confirmed)

### 🟢 XSS — `public/class-visa-acceptance-payment-gateway-expresspay-public.php:242` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/public/class-visa-acceptance-payment-gateway-expresspay-public.php
+++ b/public/class-visa-acceptance-payment-gateway-expresspay-public.php
@@ -242 +242 @@
+// FIX: esc_html( $hide_style )   /* or esc_attr / wp_kses_post depending on context */
 <div id="wc-express-checkout-product" class="wc-vas-product-checkout-container bottom active"<?php echo $hide_style; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped ?>>
```

### 🔶 FILE_UPLOAD — `admin/class-visa-acceptance-payment-gateway-unified-checkout-admin.php:75` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `BLACKLIST-UPLOAD`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: BLACKLIST-UPLOAD in __construct (reach=?) - denies ['bash', 'php'] | misses: phar,phtml,pht,phtm,htaccess,user.ini,shtml,inc,php5,php7

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `vendor-prefixed/CyberSource/ApiClient.php:214` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in callApi (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `vendor-prefixed/CyberSource/Model/Acpv1instructionsinstructionIdcredentialsAttachments.php:168` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in getContent (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `vendor-prefixed/Monolog/Logger.php:476` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in log (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `vendor-prefixed/Symfony/Component/HttpKernel/Kernel.php:345` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in initializeContainer (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `public/class-visa-acceptance-payment-gateway-unified-checkout-public.php:710` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from UNSLASHED-REQUEST reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `public/class-visa-acceptance-payment-gateway-unified-checkout-public.php:741` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from UNSLASHED-REQUEST reaches a maybe_unserialize store (key=_flex_cvv_token, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `public/class-visa-acceptance-payment-gateway-unified-checkout-public.php:754` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from UNSLASHED-REQUEST reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `public/class-visa-acceptance-payment-gateway-expresspay-public.php:573` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `privilege / auth / code`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:CRITICAL+SENSITIVE
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler express_pay_product_page_pay_for_order is [NO-GUARD | CRITICAL+SENSITIVE] with guard=wp_ajax_express_pay_for_order,wp_ajax_nopriv_express_pay_for_order and no capability check

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `vendor-prefixed/Symfony/Component/Console/Cursor.php:26` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches fopen with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches fopen

**Suggested fix (diff):**

```diff
--- a/vendor-prefixed/Symfony/Component/Console/Cursor.php
+++ b/vendor-prefixed/Symfony/Component/Console/Cursor.php
@@ -26 +26 @@
+        // FIX: use an allowlist; validate_file($this) and restrict to a known base dir
         $this->input = $input ?? (\defined('STDIN') ? \STDIN : fopen('php://input', 'r+'));
```

### ⚫ LFI — `vendor-prefixed/Symfony/Component/HttpFoundation/Request.php:236` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/vendor-prefixed/Symfony/Component/HttpFoundation/Request.php
+++ b/vendor-prefixed/Symfony/Component/HttpFoundation/Request.php
@@ -236 +236 @@
+                // FIX: use an allowlist; validate_file($content) and restrict to a known base dir
                 $content = file_get_contents('php://input');
```

### ⚫ LFI — `vendor-prefixed/Symfony/Component/HttpFoundation/Request.php:1321` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches fopen with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches fopen

**Suggested fix (diff):**

```diff
--- a/vendor-prefixed/Symfony/Component/HttpFoundation/Request.php
+++ b/vendor-prefixed/Symfony/Component/HttpFoundation/Request.php
@@ -1321 +1321 @@
+            // FIX: use an allowlist; validate_file($input) and restrict to a known base dir
             return fopen('php://input', 'r');
```

### ⚫ LFI — `vendor-prefixed/Symfony/Component/HttpFoundation/Request.php:1328` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/vendor-prefixed/Symfony/Component/HttpFoundation/Request.php
+++ b/vendor-prefixed/Symfony/Component/HttpFoundation/Request.php
@@ -1328 +1328 @@
+            // FIX: use an allowlist; validate_file($this) and restrict to a known base dir
             $this->content = file_get_contents('php://input');
```

---

```
======================================
Round Summary

Target:          visa-acceptance-solutions
Version:         2.2.2
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      10  FalsePositives(x-verified): 4
Root Cause:      <div id="wc-express-checkout-product" class="wc-vas-product-checkout-container b
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
