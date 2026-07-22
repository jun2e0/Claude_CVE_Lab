# Vulnerability Scan Report — `google-listings-and-ads` v3.7.3

- Generated: 2026-07-22 12:48:58Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `a11305fa337abffa3968b87a323a127fda3d2a1058cb8aeded7db343befa9e7d`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 1 |
| 🔵 inconclusive_authgated | 6 |
| ⚫ likely_false_positive | 10 |

## Findings (candidates / confirmed)

### 🟠 LFI — `src/API/Site/Controllers/MerchantCenter/PriceBenchmarksController.php:122` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/src/API/Site/Controllers/MerchantCenter/PriceBenchmarksController.php
+++ b/src/API/Site/Controllers/MerchantCenter/PriceBenchmarksController.php
@@ -122 +122 @@
+					// FIX: use an allowlist; validate_file($id) and restrict to a known base dir
 					'include' => [ $id ],
```

### 🟡 SSRF — `src/ConnectionTest.php:793` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/src/ConnectionTest.php
+++ b/src/ConnectionTest.php
@@ -793 +793 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post( $url, $args );
```

### 🔵 XSS — `src/ConnectionTest.php:374` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/src/ConnectionTest.php
+++ b/src/ConnectionTest.php
@@ -374 +374 @@
+									// FIX: esc_html( $_GET['account_id'] )   /* or esc_attr / wp_kses_post depending on context */
 									); ?>" <?php echo ( ($_GET['account_id'] ?? false) || $merchant_id ) ? '' : 'disabled="disabled" title="Missing account ID"' ?>>Claim Overwrite</a>
```

### 🔵 XSS — `src/ConnectionTest.php:392` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/src/ConnectionTest.php
+++ b/src/ConnectionTest.php
@@ -392 +392 @@
+										// FIX: esc_html( $_GET['account_id'] )   /* or esc_attr / wp_kses_post depending on context */
 										) ); ?>" <?php echo ( ($_GET['account_id'] ?? false) || $merchant_id ) ? '' : 'disabled="disabled" title="Missing account ID"' ?>>Switch URL</a>
```

### 🔵 XSS — `src/ConnectionTest.php:577` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/src/ConnectionTest.php
+++ b/src/ConnectionTest.php
@@ -577 +577 @@
+						// FIX: esc_html( $_GET['async'] )   /* or esc_attr / wp_kses_post depending on context */
 						<input id="async-sync-product" name="async" value=1 type="checkbox" <?php echo ! empty( $_GET['async'] ) ? 'checked' : ''; ?> />
```

### 🔵 XSS — `src/ConnectionTest.php:595` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/src/ConnectionTest.php
+++ b/src/ConnectionTest.php
@@ -595 +595 @@
+									// FIX: esc_html( $_GET['async'] )   /* or esc_attr / wp_kses_post depending on context */
 									<input id="async-sync-all-products" name="async" value=1 type="checkbox" <?php echo ! empty( $_GET['async'] ) ? 'checked' : ''; ?> />
```

### 🔵 XSS — `src/ConnectionTest.php:613` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/src/ConnectionTest.php
+++ b/src/ConnectionTest.php
@@ -613 +613 @@
+									// FIX: esc_html( $_GET['async'] )   /* or esc_attr / wp_kses_post depending on context */
 									<input id="async-delete-synced-products" name="async" value=1 type="checkbox" <?php echo ! empty( $_GET['async'] ) ? 'checked' : ''; ?> />
```

### 🔵 XSS — `src/ConnectionTest.php:632` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/src/ConnectionTest.php
+++ b/src/ConnectionTest.php
@@ -632 +632 @@
+									// FIX: esc_html( $_GET['async'] )   /* or esc_attr / wp_kses_post depending on context */
 									<input id="async-cleanup-products" name="async" value=1 type="checkbox" <?php echo ! empty( $_GET['async'] ) ? 'checked' : ''; ?> />
```

## Cross-verified false positives

### ⚫ XSS — `src/ConnectionTest.php:291` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/ConnectionTest.php
+++ b/src/ConnectionTest.php
@@ -291 +291 @@
+									// FIX: esc_html( $_GET['merchant_id'] )   /* or esc_attr / wp_kses_post depending on context */
 									<input name="merchant_id" type="text" value="<?php echo ! empty( $_GET['merchant_id'] ) ? intval( $_GET['merchant_id'] ) : ''; ?>" />
```

### ⚫ XSS — `src/ConnectionTest.php:309` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/ConnectionTest.php
+++ b/src/ConnectionTest.php
@@ -309 +309 @@
+										// FIX: esc_html( $_GET['site_url'] )   /* or esc_attr / wp_kses_post depending on context */
 										Site URL <input name="site_url" type="text" style="width:14em; font-size:.9em" value="<?php echo esc_url( ! empty( $_GET['site_url'] ) ? $_GET['site_url'] : $this->get_site_url() ); ?>" />
```

### ⚫ XSS — `src/ConnectionTest.php:312` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/ConnectionTest.php
+++ b/src/ConnectionTest.php
@@ -312 +312 @@
+										// FIX: esc_html( $_GET['account_id'] )   /* or esc_attr / wp_kses_post depending on context */
 										MC ID <input name="account_id" type="text" style="width:8em; font-size:.9em" value="<?php echo ! empty( $_GET['account_id'] ) ? intval( $_GET['account_id'] ) : ''; ?>" />
```

### ⚫ XSS — `src/ConnectionTest.php:453` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/ConnectionTest.php
+++ b/src/ConnectionTest.php
@@ -453 +453 @@
+										// FIX: esc_html( $_GET['customer_id'] )   /* or esc_attr / wp_kses_post depending on context */
 										Customer ID <input name="customer_id" type="text" value="<?php echo ! empty( $_GET['customer_id'] ) ? intval( $_GET['customer_id'] ) : ''; ?>" />
```

### ⚫ XSS — `src/ConnectionTest.php:574` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/ConnectionTest.php
+++ b/src/ConnectionTest.php
@@ -574 +574 @@
+							// FIX: esc_html( $_GET['product_id'] )   /* or esc_attr / wp_kses_post depending on context */
 							Product ID <input name="product_id" type="text" value="<?php echo ! empty( $_GET['product_id'] ) ? intval( $_GET['product_id'] ) : ''; ?>" />
```

### ⚫ XSS — `src/ConnectionTest.php:584` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/ConnectionTest.php
+++ b/src/ConnectionTest.php
@@ -584 +584 @@
+					// FIX: esc_html( $_GET['merchant_id'] )   /* or esc_attr / wp_kses_post depending on context */
 					<input name="merchant_id" type="hidden" value="<?php echo ! empty( $_GET['merchant_id'] ) ? intval( $_GET['merchant_id'] ) : ''; ?>" />
```

### ⚫ XSS — `src/ConnectionTest.php:602` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/ConnectionTest.php
+++ b/src/ConnectionTest.php
@@ -602 +602 @@
+					// FIX: esc_html( $_GET['merchant_id'] )   /* or esc_attr / wp_kses_post depending on context */
 					<input name="merchant_id" type="hidden" value="<?php echo ! empty( $_GET['merchant_id'] ) ? intval( $_GET['merchant_id'] ) : ''; ?>" />
```

### ⚫ XSS — `src/ConnectionTest.php:621` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/ConnectionTest.php
+++ b/src/ConnectionTest.php
@@ -621 +621 @@
+					// FIX: esc_html( $_GET['merchant_id'] )   /* or esc_attr / wp_kses_post depending on context */
 					<input name="merchant_id" type="hidden" value="<?php echo ! empty( $_GET['merchant_id'] ) ? intval( $_GET['merchant_id'] ) : ''; ?>" />
```

### ⚫ XSS — `src/ConnectionTest.php:640` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/ConnectionTest.php
+++ b/src/ConnectionTest.php
@@ -640 +640 @@
+					// FIX: esc_html( $_GET['merchant_id'] )   /* or esc_attr / wp_kses_post depending on context */
 					<input name="merchant_id" type="hidden" value="<?php echo ! empty( $_GET['merchant_id'] ) ? intval( $_GET['merchant_id'] ) : ''; ?>" />
```

### ⚫ XSS — `src/Integration/JetpackWPCOM.php:106` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Integration/JetpackWPCOM.php
+++ b/src/Integration/JetpackWPCOM.php
@@ -106 +106 @@
+		// FIX: esc_html( $http_host )   /* or esc_attr / wp_kses_post depending on context */
 		echo "<input type='hidden' name='jetpack_json_api_original_query' value='" . esc_url( set_url_scheme( $http_host . $request_uri ) ) . "' />\n";
```

---

```
======================================
Round Summary

Target:          google-listings-and-ads
Version:         3.7.3
Finding:         lfi via include/require
Status:          likely_true_positive
Candidates:      8  FalsePositives(x-verified): 10
Root Cause:      'include' => [ $id ],
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
