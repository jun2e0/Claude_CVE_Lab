# Vulnerability Scan Report — `google-listings-and-ads` v3.8.1

- Generated: 2026-07-31 11:41:46Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `41737b511bd16bbb7057275472542d9b9ae006f1fc547590b0bf0bd775d07a7a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 1 |
| 🔵 inconclusive_authgated | 6 |
| ⚫ likely_false_positive | 22 |

> Knowledge base has 18 prior record(s) for this plugin (consulted to avoid repeat false positives).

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

### 🟡 SSRF — `src/ConnectionTest.php:917` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/src/ConnectionTest.php
+++ b/src/ConnectionTest.php
@@ -917 +917 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post( $url, $args );
```

### 🔵 XSS — `src/ConnectionTest.php:498` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/src/ConnectionTest.php
+++ b/src/ConnectionTest.php
@@ -498 +498 @@
+									// FIX: esc_html( $_GET['account_id'] )   /* or esc_attr / wp_kses_post depending on context */
 									); ?>" <?php echo ( ($_GET['account_id'] ?? false) || $merchant_id ) ? '' : 'disabled="disabled" title="Missing account ID"' ?>>Claim Overwrite</a>
```

### 🔵 XSS — `src/ConnectionTest.php:516` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/src/ConnectionTest.php
+++ b/src/ConnectionTest.php
@@ -516 +516 @@
+										// FIX: esc_html( $_GET['account_id'] )   /* or esc_attr / wp_kses_post depending on context */
 										) ); ?>" <?php echo ( ($_GET['account_id'] ?? false) || $merchant_id ) ? '' : 'disabled="disabled" title="Missing account ID"' ?>>Switch URL</a>
```

### 🔵 XSS — `src/ConnectionTest.php:701` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/src/ConnectionTest.php
+++ b/src/ConnectionTest.php
@@ -701 +701 @@
+						// FIX: esc_html( $_GET['async'] )   /* or esc_attr / wp_kses_post depending on context */
 						<input id="async-sync-product" name="async" value=1 type="checkbox" <?php echo ! empty( $_GET['async'] ) ? 'checked' : ''; ?> />
```

### 🔵 XSS — `src/ConnectionTest.php:719` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/src/ConnectionTest.php
+++ b/src/ConnectionTest.php
@@ -719 +719 @@
+									// FIX: esc_html( $_GET['async'] )   /* or esc_attr / wp_kses_post depending on context */
 									<input id="async-sync-all-products" name="async" value=1 type="checkbox" <?php echo ! empty( $_GET['async'] ) ? 'checked' : ''; ?> />
```

### 🔵 XSS — `src/ConnectionTest.php:737` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/src/ConnectionTest.php
+++ b/src/ConnectionTest.php
@@ -737 +737 @@
+									// FIX: esc_html( $_GET['async'] )   /* or esc_attr / wp_kses_post depending on context */
 									<input id="async-delete-synced-products" name="async" value=1 type="checkbox" <?php echo ! empty( $_GET['async'] ) ? 'checked' : ''; ?> />
```

### 🔵 XSS — `src/ConnectionTest.php:756` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/src/ConnectionTest.php
+++ b/src/ConnectionTest.php
@@ -756 +756 @@
+									// FIX: esc_html( $_GET['async'] )   /* or esc_attr / wp_kses_post depending on context */
 									<input id="async-cleanup-products" name="async" value=1 type="checkbox" <?php echo ! empty( $_GET['async'] ) ? 'checked' : ''; ?> />
```

## Cross-verified false positives

### ⚫ XSS — `src/ConnectionTest.php:298` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/ConnectionTest.php
+++ b/src/ConnectionTest.php
@@ -298 +298 @@
+									// FIX: esc_html( $_GET['merchant_id'] )   /* or esc_attr / wp_kses_post depending on context */
 									<input name="merchant_id" type="text" value="<?php echo ! empty( $_GET['merchant_id'] ) ? intval( $_GET['merchant_id'] ) : ''; ?>" />
```

### ⚫ XSS — `src/ConnectionTest.php:314` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/ConnectionTest.php
+++ b/src/ConnectionTest.php
@@ -314 +314 @@
+									// FIX: esc_html( $_GET['mapi_product_id'] )   /* or esc_attr / wp_kses_post depending on context */
 									<input name="mapi_product_id" type="text" style="width:24em" placeholder="online~en~US~sku123" value="<?php echo isset( $_GET['mapi_product_id'] ) ? esc_attr( $_GET['mapi_product_id'] ) : ''; ?>" />
```

### ⚫ XSS — `src/ConnectionTest.php:330` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/ConnectionTest.php
+++ b/src/ConnectionTest.php
@@ -330 +330 @@
+									// FIX: esc_html( $_GET['mapi_product_ids'] )   /* or esc_attr / wp_kses_post depending on context */
 									<input name="mapi_product_ids" type="text" style="width:36em" placeholder="id1, id2, id3" value="<?php echo isset( $_GET['mapi_product_ids'] ) ? esc_attr( $_GET['mapi_product_ids'] ) : ''; ?>" />
```

### ⚫ XSS — `src/ConnectionTest.php:346` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/ConnectionTest.php
+++ b/src/ConnectionTest.php
@@ -346 +346 @@
+									// FIX: esc_html( $_GET['mapi_ds_language'] )   /* or esc_attr / wp_kses_post depending on context */
 									<input name="mapi_ds_language" type="text" style="width:5em" placeholder="en" value="<?php echo isset( $_GET['mapi_ds_language'] ) ? esc_attr( $_GET['mapi_ds_language'] ) : 'en'; ?>" />
```

### ⚫ XSS — `src/ConnectionTest.php:347` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/ConnectionTest.php
+++ b/src/ConnectionTest.php
@@ -347 +347 @@
+									// FIX: esc_html( $_GET['mapi_ds_feed'] )   /* or esc_attr / wp_kses_post depending on context */
 									<input name="mapi_ds_feed" type="text" style="width:5em" placeholder="US" value="<?php echo isset( $_GET['mapi_ds_feed'] ) ? esc_attr( $_GET['mapi_ds_feed'] ) : 'US'; ?>" />
```

### ⚫ XSS — `src/ConnectionTest.php:363` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/ConnectionTest.php
+++ b/src/ConnectionTest.php
@@ -363 +363 @@
+									// FIX: esc_html( $_GET['mapi_offer_id'] )   /* or esc_attr / wp_kses_post depending on context */
 									<input name="mapi_offer_id" type="text" style="width:18em" placeholder="offer id" value="<?php echo isset( $_GET['mapi_offer_id'] ) ? esc_attr( $_GET['mapi_offer_id'] ) : ''; ?>" />
```

### ⚫ XSS — `src/ConnectionTest.php:364` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/ConnectionTest.php
+++ b/src/ConnectionTest.php
@@ -364 +364 @@
+									// FIX: esc_html( $_GET['mapi_title'] )   /* or esc_attr / wp_kses_post depending on context */
 									<input name="mapi_title" type="text" style="width:22em" placeholder="product title" value="<?php echo isset( $_GET['mapi_title'] ) ? esc_attr( $_GET['mapi_title'] ) : ''; ?>" />
```

### ⚫ XSS — `src/ConnectionTest.php:380` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/ConnectionTest.php
+++ b/src/ConnectionTest.php
@@ -380 +380 @@
+									// FIX: esc_html( $_GET['mapi_offer_ids'] )   /* or esc_attr / wp_kses_post depending on context */
 									<input name="mapi_offer_ids" type="text" style="width:36em" placeholder="offer1, offer2, offer3" value="<?php echo isset( $_GET['mapi_offer_ids'] ) ? esc_attr( $_GET['mapi_offer_ids'] ) : ''; ?>" />
```

### ⚫ XSS — `src/ConnectionTest.php:396` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/ConnectionTest.php
+++ b/src/ConnectionTest.php
@@ -396 +396 @@
+									// FIX: esc_html( $_GET['mapi_patch_offer_id'] )   /* or esc_attr / wp_kses_post depending on context */
 									<input name="mapi_patch_offer_id" type="text" style="width:14em" placeholder="offer id" value="<?php echo isset( $_GET['mapi_patch_offer_id'] ) ? esc_attr( $_GET['mapi_patch_offer_id'] ) : ''; ?>" />
```

### ⚫ XSS — `src/ConnectionTest.php:397` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/ConnectionTest.php
+++ b/src/ConnectionTest.php
@@ -397 +397 @@
+									// FIX: esc_html( $_GET['mapi_patch_attribute'] )   /* or esc_attr / wp_kses_post depending on context */
 									<input name="mapi_patch_attribute" type="text" style="width:10em" placeholder="title" value="<?php echo isset( $_GET['mapi_patch_attribute'] ) ? esc_attr( $_GET['mapi_patch_attribute'] ) : 'title'; ?>" />
```

### ⚫ XSS — `src/ConnectionTest.php:398` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/ConnectionTest.php
+++ b/src/ConnectionTest.php
@@ -398 +398 @@
+									// FIX: esc_html( $_GET['mapi_patch_value'] )   /* or esc_attr / wp_kses_post depending on context */
 									<input name="mapi_patch_value" type="text" style="width:18em" placeholder="new value" value="<?php echo isset( $_GET['mapi_patch_value'] ) ? esc_attr( $_GET['mapi_patch_value'] ) : ''; ?>" />
```

### ⚫ XSS — `src/ConnectionTest.php:414` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/ConnectionTest.php
+++ b/src/ConnectionTest.php
@@ -414 +414 @@
+									// FIX: esc_html( $_GET['mapi_patch_offer_ids'] )   /* or esc_attr / wp_kses_post depending on context */
 									<input name="mapi_patch_offer_ids" type="text" style="width:28em" placeholder="offer1, offer2, offer3" value="<?php echo isset( $_GET['mapi_patch_offer_ids'] ) ? esc_attr( $_GET['mapi_patch_offer_ids'] ) : ''; ?>" />
```

### ⚫ XSS — `src/ConnectionTest.php:415` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/ConnectionTest.php
+++ b/src/ConnectionTest.php
@@ -415 +415 @@
+									// FIX: esc_html( $_GET['mapi_patch_title'] )   /* or esc_attr / wp_kses_post depending on context */
 									<input name="mapi_patch_title" type="text" style="width:18em" placeholder="new title for all" value="<?php echo isset( $_GET['mapi_patch_title'] ) ? esc_attr( $_GET['mapi_patch_title'] ) : ''; ?>" />
```

### ⚫ XSS — `src/ConnectionTest.php:433` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/ConnectionTest.php
+++ b/src/ConnectionTest.php
@@ -433 +433 @@
+										// FIX: esc_html( $_GET['site_url'] )   /* or esc_attr / wp_kses_post depending on context */
 										Site URL <input name="site_url" type="text" style="width:14em; font-size:.9em" value="<?php echo esc_url( ! empty( $_GET['site_url'] ) ? $_GET['site_url'] : $this->get_site_url() ); ?>" />
```

### ⚫ XSS — `src/ConnectionTest.php:436` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/ConnectionTest.php
+++ b/src/ConnectionTest.php
@@ -436 +436 @@
+										// FIX: esc_html( $_GET['account_id'] )   /* or esc_attr / wp_kses_post depending on context */
 										MC ID <input name="account_id" type="text" style="width:8em; font-size:.9em" value="<?php echo ! empty( $_GET['account_id'] ) ? intval( $_GET['account_id'] ) : ''; ?>" />
```

### ⚫ XSS — `src/ConnectionTest.php:577` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/ConnectionTest.php
+++ b/src/ConnectionTest.php
@@ -577 +577 @@
+										// FIX: esc_html( $_GET['customer_id'] )   /* or esc_attr / wp_kses_post depending on context */
 										Customer ID <input name="customer_id" type="text" value="<?php echo ! empty( $_GET['customer_id'] ) ? intval( $_GET['customer_id'] ) : ''; ?>" />
```

### ⚫ XSS — `src/ConnectionTest.php:698` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/ConnectionTest.php
+++ b/src/ConnectionTest.php
@@ -698 +698 @@
+							// FIX: esc_html( $_GET['product_id'] )   /* or esc_attr / wp_kses_post depending on context */
 							Product ID <input name="product_id" type="text" value="<?php echo ! empty( $_GET['product_id'] ) ? intval( $_GET['product_id'] ) : ''; ?>" />
```

### ⚫ XSS — `src/ConnectionTest.php:708` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/ConnectionTest.php
+++ b/src/ConnectionTest.php
@@ -708 +708 @@
+					// FIX: esc_html( $_GET['merchant_id'] )   /* or esc_attr / wp_kses_post depending on context */
 					<input name="merchant_id" type="hidden" value="<?php echo ! empty( $_GET['merchant_id'] ) ? intval( $_GET['merchant_id'] ) : ''; ?>" />
```

### ⚫ XSS — `src/ConnectionTest.php:726` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/ConnectionTest.php
+++ b/src/ConnectionTest.php
@@ -726 +726 @@
+					// FIX: esc_html( $_GET['merchant_id'] )   /* or esc_attr / wp_kses_post depending on context */
 					<input name="merchant_id" type="hidden" value="<?php echo ! empty( $_GET['merchant_id'] ) ? intval( $_GET['merchant_id'] ) : ''; ?>" />
```

### ⚫ XSS — `src/ConnectionTest.php:745` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/ConnectionTest.php
+++ b/src/ConnectionTest.php
@@ -745 +745 @@
+					// FIX: esc_html( $_GET['merchant_id'] )   /* or esc_attr / wp_kses_post depending on context */
 					<input name="merchant_id" type="hidden" value="<?php echo ! empty( $_GET['merchant_id'] ) ? intval( $_GET['merchant_id'] ) : ''; ?>" />
```

### ⚫ XSS — `src/ConnectionTest.php:764` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/ConnectionTest.php
+++ b/src/ConnectionTest.php
@@ -764 +764 @@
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
Version:         3.8.1
Finding:         lfi via include/require
Status:          likely_true_positive
Candidates:      8  FalsePositives(x-verified): 22
Root Cause:      'include' => [ $id ],
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
