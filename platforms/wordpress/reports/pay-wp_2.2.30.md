# Vulnerability Scan Report — `pay-wp` v2.2.30

- Generated: 2026-08-23 06:04:36Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `b47c3a837ff0249d15cd351c0e9c65dfbff5d2d70e3d8a55558e0b2fa74ae745`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🔶 axis_review | 3 |
| 🟣 authz_review | 1 |
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 4 |

## Findings (candidates / confirmed)

### 🟠 XSS — `src/BlueMediaApi/Handlers/APIHandler.php:33` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/src/BlueMediaApi/Handlers/APIHandler.php
+++ b/src/BlueMediaApi/Handlers/APIHandler.php
@@ -33 +33 @@
+		// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 		$this->logger->debug(print_r($_GET, true ));
```

### 🟠 XSS — `src/WooCommerceGateway/SubscriptionGateway.php:143` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/src/WooCommerceGateway/SubscriptionGateway.php
+++ b/src/WooCommerceGateway/SubscriptionGateway.php
@@ -143 +143 @@
+			// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 			$this->logger->log( 'debug', 'No recurring data ' . print_r( $_POST, true ) );
```

### 🟣 BROKEN_ACCESS_CONTROL — `src/BlueMediaApi/Handlers/APIHandler.php:28` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-wc-api:wc-gateway-wppay`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-wc-api handler check_autopay_response() writes option/meta/user/post (via a helper it calls) with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `src/Blocks/PaymentBlock.php:30` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `BLACKLIST-UPLOAD`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: BLACKLIST-UPLOAD in __construct (reach=?) - denies ['bash'] | misses: phar,phtml,pht,phtm,htaccess,user.ini,shtml,inc,php,php5

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `src/WooCommerceGateway/StandardPaymentGateway.php:136` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in itn_response (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `src/BlueMediaApi/BlueMediaClient.php:277` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from RAW-BODY reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ FILE_UPLOAD — `vendor_prefixed/guzzlehttp/guzzle/src/Middleware.php:166` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('vendor_prefixed'), not plugin-authored attack surface. axis upload: NO-EXT-CHECK in log (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### ⚫ FILE_UPLOAD — `vendor_prefixed/guzzlehttp/psr7/src/Utils.php:451` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('vendor_prefixed'), not plugin-authored attack surface. axis upload: NO-EXT-CHECK in streamFor (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### ⚫ PHP_OBJECT_INJECTION — `vendor_prefixed/wpdesk/wp-plugin-flow-common/src/PluginBootstrap.php:108` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('vendor_prefixed'), not plugin-authored attack surface. axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### ⚫ PHP_OBJECT_INJECTION — `vendor_prefixed/wpdesk/wp-wpdesk-tracker/src/data_provider/class-wpdesk-tracker-data-provider-identification-gdpr.php:37` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('vendor_prefixed'), not plugin-authored attack surface. axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          pay-wp
Version:         2.2.30
Finding:         xss via print_r
Status:          likely_true_positive
Candidates:      6  FalsePositives(x-verified): 4
Root Cause:      $this->logger->debug(print_r($_GET, true ));
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
