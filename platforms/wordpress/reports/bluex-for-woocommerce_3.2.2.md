# Vulnerability Scan Report — `bluex-for-woocommerce` v3.2.2

- Generated: 2026-07-29 02:24:47Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `e80dd2f654a88931b5535df42c69bf4de4898a28e9a0eeaf5c1a64afbad417a4`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 3 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🟣 authz_review | 2 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `includes/api/endpoints/class-wc-correios-update-credentials.php:38` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/api/endpoints/class-wc-correios-update-credentials.php
+++ b/includes/api/endpoints/class-wc-correios-update-credentials.php
@@ -38 +38 @@
+                // FIX: esc_html( $store_id )   /* or esc_attr / wp_kses_post depending on context */
                 bluex_log('error', 'Invalid parameters for update_credentials endpoint. StoreID: ' . print_r($store_id, true) . ' Credentials: ' . print_r($credentials, true));
```

### 🟠 XSS — `includes/class-bluex-granular-zones-config.php:485` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/class-bluex-granular-zones-config.php
+++ b/includes/class-bluex-granular-zones-config.php
@@ -485 +485 @@
+            // FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
             error_log('POST data: ' . print_r($_POST, true));
```

### 🟠 XSS — `includes/class-wc-correios-autofill-addresses.php:224` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [interprocedural (param $postcode)]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/class-wc-correios-autofill-addresses.php
+++ b/includes/class-wc-correios-autofill-addresses.php
@@ -224 +224 @@
+			// FIX: esc_html( $postcode )   /* or esc_attr / wp_kses_post depending on context */
 			self::logger( sprintf( 'Address for "%s" found successfully: %s', $postcode, print_r( $address, true ) ) ); // @codingStandardsIgnoreLine
```

### 🟢 XSS — `includes/logger/helper.php:8` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $message)]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/logger/helper.php
+++ b/includes/logger/helper.php
@@ -8 +8 @@
+// FIX: esc_html( $message )   /* or esc_attr / wp_kses_post depending on context */
 $message = print_r($message, true);
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/integrations/class-wc-correios-integration.php:105` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:validate_integration_is_active`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler ajax_validate_integration_is_active() writes option/meta/user/post (via a helper it calls) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['correios_integration_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/integrations/class-wc-correios-integration.php:108` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:update_integration_credentials`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler ajax_update_integration_credentials() writes option/meta/user/post (via a helper it calls) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['correios_integration_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SQLI — `includes/class-wc-correios-autofill-addresses.php:104` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-wc-correios-autofill-addresses.php
+++ b/includes/class-wc-correios-autofill-addresses.php
@@ -104 +104 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $address )   /* never interpolate raw */
 		$address = $wpdb->get_row( $wpdb->prepare( "SELECT * FROM $table WHERE postcode = %s;", $postcode ) ); // @codingStandardsIgnoreLine
```

---

```
======================================
Round Summary

Target:          bluex-for-woocommerce
Version:         3.2.2
Finding:         xss via print_r
Status:          likely_true_positive
Candidates:      6  FalsePositives(x-verified): 1
Root Cause:      bluex_log('error', 'Invalid parameters for update_credentials endpoint. StoreID:
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
